using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using FinanceAI.Core.Transport;

namespace FinanceAI.Core.Account;

/// <summary>Описывает поставщика из локального каталога без банковских секретов.</summary>
public sealed record BankDefinition(string ProviderId, string Name, string Kind);

/// <summary>Хранит подтверждённое состояние одного поставщика владельца.</summary>
public sealed record BankConnection(
    BankDefinition Bank,
    bool Connected,
    string State = "absent",
    long Generation = 0,
    DateTimeOffset? ExpiresAt = null);

/// <summary>Возвращает инвентарь пяти поставщиков и признаки первого входа.</summary>
public sealed record BankListResult(
    IReadOnlyList<BankConnection> Banks,
    bool PromptFirstBank,
    bool EntitlementsReady = false,
    bool Live = true);

/// <summary>Квитанция подключения или отключения без секретов.</summary>
public sealed record BankMutationReceipt(string ProviderId, long Generation, string State);

/// <summary>Сеанс удалённого входа в банк.</summary>
public sealed record BankLoginSession(Guid LoginId, DateTimeOffset ExpiresAt);

/// <summary>Кадр изолированного браузера и проверенный origin.</summary>
public sealed record BankLoginFrame(long Seq, string Origin, string? Frame, string State);

/// <summary>Результат одного пользовательского события входа.</summary>
public sealed record BankLoginInputResult(long Seq, string State);

/// <summary>Вызывает живой и совместимый банковский API без повторной отправки секретов.</summary>
public sealed class BankClient(SessionCoordinator session)
{
    public const string Disclosure =
        "Пароль и код из СМС не сохраняются и не передаются модели; на сервере в изолированном профиле хранится только зашифрованная браузерная сессия банка, которую можно удалить в любой момент.";

    public const string InvestDisclosure =
        "Ты предоставляешь API-токен, созданный в Т-Инвестиции. Токен хранится на сервере в зашифрованном виде для MCP-коннектора, никогда не показывается обратно и не передаётся LLM.";

    public static readonly IReadOnlyList<BankDefinition> Catalog =
    [
        new("tbank_web", "Т-Банк", "browser"),
        new("sber_web", "Сбер", "browser"),
        new("alfa_web", "Альфа-Банк", "browser"),
        new("vtb_web", "ВТБ", "browser"),
        new("tinvest_mcp", "Т-Инвестиции", "mcp")
    ];

    private static readonly HashSet<string> LiveStates = new(StringComparer.Ordinal)
    {
        "absent", "saved", "login_required", "auth_required", "token_required",
        "verifying", "publishing", "ready", "revoking", "unavailable"
    };

    private static readonly Regex TokenPattern = new(
        "^[A-Za-z0-9._~+/-]+=*$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    /// <summary>Проверяет токен Т-Инвестиций по локальному контракту драйвера.</summary>
    public static bool IsValidToken(string? token)
    {
        if (token is null || token.Length is < 1 or > 4096)
            return false;
        foreach (char symbol in token)
        {
            if (symbol is '\0' or '\r' or '\n' or ' ' or '\t' || symbol > 0x7F)
                return false;
        }
        if (Encoding.ASCII.GetByteCount(token) != token.Length)
            return false;
        return TokenPattern.IsMatch(token);
    }

    /// <summary>Возвращает русскую подпись состояния без показа кода сервера.</summary>
    public static string StatusLabel(string state) => state switch
    {
        "ready" => "Готово",
        "login_required" or "auth_required" => "Требуется вход в банк",
        "token_required" => "Требуется токен",
        "verifying" or "publishing" => "Подключается…",
        "revoking" => "Отключается…",
        "saved" => "Сохранён",
        "unavailable" => "Недоступен",
        "absent" => "",
        _ => "Недоступен"
    };

    /// <summary>Читает живой список либо совместимый список после ответа 404.</summary>
    public Task<BankListResult> ListAsync(CancellationToken cancellation = default) =>
        LiveOrLegacyAsync(
            "/user/v1/banks/live/list",
            new JsonObject(),
            ParseLiveList,
            "/user/v1/banks/list",
            ParseLegacyList,
            cancellation);

    /// <summary>Подключает поставщика с указанным поколением либо сохраняет выбор в совместимом API.</summary>
    public async Task<BankMutationReceipt> ConnectAsync(
        string providerId, long generation, CancellationToken cancellation = default)
    {
        RequireProvider(providerId);
        try
        {
            return await CallAsync(
                "/user/v1/banks/live/connect",
                new JsonObject { ["provider_id"] = providerId, ["generation"] = generation },
                json => ParseMutation(json, providerId),
                cancellation,
                retryTransport: true,
                replayAfterRefresh: false);
        }
        catch (AccountFault fault) when (fault.Status == 404)
        {
            await CallAsync(
                "/user/v1/banks/add",
                new JsonObject { ["provider_id"] = providerId },
                json => ParseLegacyMutation(json, providerId, present: true),
                cancellation,
                retryTransport: true,
                replayAfterRefresh: false);
            return new(providerId, generation, "saved");
        }
    }

    /// <summary>Отключает поставщика с текущим поколением либо снимает совместимый выбор.</summary>
    public async Task<BankMutationReceipt> DisconnectAsync(
        string providerId, long generation, CancellationToken cancellation = default)
    {
        RequireProvider(providerId);
        try
        {
            return await CallAsync(
                "/user/v1/banks/live/disconnect",
                new JsonObject { ["provider_id"] = providerId, ["generation"] = generation },
                json => ParseMutation(json, providerId),
                cancellation,
                retryTransport: true,
                replayAfterRefresh: false);
        }
        catch (AccountFault fault) when (fault.Status == 404)
        {
            await CallAsync(
                "/user/v1/banks/remove",
                new JsonObject { ["provider_id"] = providerId },
                json => ParseLegacyMutation(json, providerId, present: false),
                cancellation,
                retryTransport: true,
                replayAfterRefresh: false);
            return new(providerId, generation, "absent");
        }
    }

    /// <summary>Совместимое имя для подключения без явного поколения.</summary>
    public Task AddAsync(string providerId, CancellationToken cancellation = default) =>
        ConnectAsync(providerId, 0, cancellation);

    /// <summary>Совместимое имя для отключения без явного поколения.</summary>
    public Task RemoveAsync(string providerId, CancellationToken cancellation = default) =>
        DisconnectAsync(providerId, 0, cancellation);

    /// <summary>Фиксирует отказ от первого приглашения.</summary>
    public Task DismissOnboardingAsync(CancellationToken cancellation = default) =>
        CallAsync(
            "/user/v1/banks/onboarding/dismiss",
            new JsonObject(),
            json =>
            {
                if (json.ValueKind != JsonValueKind.Object || json.EnumerateObject().Count() != 1 ||
                    !json.TryGetProperty("prompt_first_bank", out var prompt) ||
                    prompt.ValueKind != JsonValueKind.False)
                    throw new InvalidDataException();
                return true;
            },
            cancellation,
            retryTransport: true,
            replayAfterRefresh: true);

    /// <summary>Передаёт свежий токен только после локальной проверки формата.</summary>
    public Task<BankMutationReceipt> SubmitTokenAsync(
        long generation, string token, CancellationToken cancellation = default)
    {
        if (!IsValidToken(token))
            throw new ArgumentException("Invalid token.", nameof(token));
        return CallAsync(
            "/user/v1/banks/live/token",
            new JsonObject
            {
                ["provider_id"] = "tinvest_mcp",
                ["generation"] = generation,
                ["token"] = token
            },
            json =>
            {
                var receipt = ParseMutation(json, "tinvest_mcp");
                if (receipt.State != "verifying")
                    throw new InvalidDataException();
                return receipt;
            },
            cancellation,
            retryTransport: false,
            replayAfterRefresh: false);
    }

    /// <summary>Открывает изолированный вход в банк.</summary>
    public Task<BankLoginSession> StartLoginAsync(
        string providerId, long generation, CancellationToken cancellation = default)
    {
        RequireBrowser(providerId);
        return CallAsync(
            "/user/v1/banks/live/login/start",
            new JsonObject { ["provider_id"] = providerId, ["generation"] = generation },
            ParseLoginStart,
            cancellation,
            retryTransport: true,
            replayAfterRefresh: false);
    }

    /// <summary>Читает очередной кадр входа с новым идентификатором запроса.</summary>
    public Task<BankLoginFrame> ReadLoginFrameAsync(
        string providerId, long generation, Guid loginId, CancellationToken cancellation = default)
    {
        RequireBrowser(providerId);
        return CallAsync(
            "/user/v1/banks/live/login/frame",
            new JsonObject
            {
                ["provider_id"] = providerId,
                ["generation"] = generation,
                ["login_id"] = loginId.ToString()
            },
            ParseLoginFrame,
            cancellation,
            retryTransport: true,
            replayAfterRefresh: true);
    }

    /// <summary>Отправляет одно событие владельца без повторной передачи при обрыве.</summary>
    public Task<BankLoginInputResult> SendLoginInputAsync(
        string providerId,
        long generation,
        Guid loginId,
        long seq,
        JsonObject @event,
        CancellationToken cancellation = default)
    {
        RequireBrowser(providerId);
        ArgumentNullException.ThrowIfNull(@event);
        return CallAsync(
            "/user/v1/banks/live/login/input",
            new JsonObject
            {
                ["provider_id"] = providerId,
                ["generation"] = generation,
                ["login_id"] = loginId.ToString(),
                ["seq"] = seq,
                ["event"] = @event
            },
            ParseLoginInput,
            cancellation,
            retryTransport: false,
            replayAfterRefresh: false);
    }

    private async Task<T> LiveOrLegacyAsync<T>(
        string livePath,
        JsonObject body,
        Func<JsonElement, T> liveParse,
        string legacyPath,
        Func<JsonElement, T> legacyParse,
        CancellationToken cancellation)
    {
        try
        {
            return await CallAsync(livePath, body, liveParse, cancellation, true, true);
        }
        catch (AccountFault fault) when (fault.Status == 404)
        {
            return await CallAsync(legacyPath, body, legacyParse, cancellation, true, true);
        }
    }

    private async Task<T> CallAsync<T>(
        string path,
        JsonObject body,
        Func<JsonElement, T> parse,
        CancellationToken cancellation,
        bool retryTransport,
        bool replayAfterRefresh)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(body, AccountJson.Default.JsonObject);
        Guid requestId = Guid.NewGuid();
        return await session.RunAsync(async (api, tokens, token) =>
        {
            async Task<HttpResponseMessage> Send(TokenPair pair, Guid id) =>
                await api.SendAsync(HttpMethod.Post, path, id, payload, pair.Access, token);

            HttpResponseMessage response;
            try { response = await Send(tokens, requestId); }
            catch (HttpRequestException) when (retryTransport)
            {
                response = await Send(tokens, requestId);
            }

            using (response)
            {
                if (response.StatusCode == HttpStatusCode.Unauthorized)
                {
                    var next = await session.RefreshAsync(tokens, token);
                    if (!replayAfterRefresh)
                        throw new HttpRequestException("Reload state after access rotation.");
                    requestId = Guid.NewGuid();
                    using var refreshed = await Send(next, requestId);
                    return parse(await ReadAsync(refreshed, token));
                }

                return parse(await ReadAsync(response, token));
            }
        }, cancellation);
    }

    private static async Task<JsonElement> ReadAsync(HttpResponseMessage response, CancellationToken cancellation)
    {
        if (!response.IsSuccessStatusCode)
            throw await AccountFault.FromAsync(response, cancellation);
        using var document = JsonDocument.Parse(
            await response.Content.ReadAsByteArrayAsync(cancellation),
            new JsonDocumentOptions { AllowDuplicateProperties = false });
        return document.RootElement.Clone();
    }

    /// <summary>Разбирает живой список из пяти поставщиков в каноническом порядке.</summary>
    private static BankListResult ParseLiveList(JsonElement json)
    {
        RequireExactKeys(json, "providers", "prompt_first_bank", "entitlements_ready");
        if (!json.TryGetProperty("providers", out var providers) || providers.ValueKind != JsonValueKind.Array ||
            !json.TryGetProperty("prompt_first_bank", out var prompt) ||
            prompt.ValueKind is not (JsonValueKind.True or JsonValueKind.False) ||
            !json.TryGetProperty("entitlements_ready", out var ready) ||
            ready.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            throw new InvalidDataException();

        var items = providers.EnumerateArray().ToArray();
        if (items.Length != Catalog.Count)
            throw new InvalidDataException();

        var list = new BankConnection[Catalog.Count];
        for (int i = 0; i < Catalog.Count; i++)
        {
            var definition = Catalog[i];
            var item = items[i];
            RequireExactKeys(item, "provider_id", "label", "kind", "state", "generation", "expires_at");
            if (!item.GetProperty("provider_id").ValueEquals(definition.ProviderId) ||
                !item.GetProperty("label").ValueEquals(definition.Name) ||
                !item.GetProperty("kind").ValueEquals(definition.Kind))
                throw new InvalidDataException();
            string? state = item.GetProperty("state").GetString();
            if (state is null || !LiveStates.Contains(state))
                throw new InvalidDataException();
            long generation = item.GetProperty("generation").GetInt64();
            if (generation < 0 || (state == "absent" && generation < 0))
                throw new InvalidDataException();
            DateTimeOffset? expires = null;
            var expiresNode = item.GetProperty("expires_at");
            if (expiresNode.ValueKind == JsonValueKind.String)
                expires = expiresNode.GetDateTimeOffset();
            else if (expiresNode.ValueKind != JsonValueKind.Null)
                throw new InvalidDataException();
            list[i] = new(definition, state != "absent", state, generation, expires);
        }

        return new(list, prompt.GetBoolean(), ready.GetBoolean(), Live: true);
    }

    /// <summary>Дополняет совместимый список четырёх банков брокером без живого состояния.</summary>
    private static BankListResult ParseLegacyList(JsonElement json)
    {
        RequireExactKeys(json, "banks", "prompt_first_bank");
        if (!json.TryGetProperty("banks", out var banks) || banks.ValueKind != JsonValueKind.Array ||
            !json.TryGetProperty("prompt_first_bank", out var prompt) ||
            prompt.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            throw new InvalidDataException();

        var saved = new HashSet<string>(StringComparer.Ordinal);
        var legacy = Catalog.Where(item => item.Kind == "browser").ToDictionary(item => item.ProviderId, StringComparer.Ordinal);
        foreach (var item in banks.EnumerateArray())
        {
            RequireExactKeys(item, "provider_id", "label", "status");
            if (!item.TryGetProperty("provider_id", out var id) || id.ValueKind != JsonValueKind.String ||
                !legacy.TryGetValue(id.GetString()!, out var bank) || !saved.Add(bank.ProviderId) ||
                !item.TryGetProperty("label", out var label) || !label.ValueEquals(bank.Name) ||
                !item.TryGetProperty("status", out var status) || !status.ValueEquals("saved"))
                throw new InvalidDataException();
        }

        if (prompt.GetBoolean() && saved.Count != 0)
            throw new InvalidDataException();

        var list = Catalog.Select(bank =>
        {
            bool connected = saved.Contains(bank.ProviderId);
            return new BankConnection(bank, connected, connected ? "saved" : "absent");
        }).ToArray();
        return new(list, prompt.GetBoolean(), EntitlementsReady: false, Live: false);
    }

    private static BankMutationReceipt ParseMutation(JsonElement json, string providerId)
    {
        RequireExactKeys(json, "provider_id", "generation", "state");
        if (!json.GetProperty("provider_id").ValueEquals(providerId))
            throw new InvalidDataException();
        string? state = json.GetProperty("state").GetString();
        if (state is null || !LiveStates.Contains(state))
            throw new InvalidDataException();
        return new(providerId, json.GetProperty("generation").GetInt64(), state);
    }

    private static bool ParseLegacyMutation(JsonElement json, string providerId, bool present)
    {
        RequireExactKeys(json, "provider_id", "present");
        if (!json.GetProperty("provider_id").ValueEquals(providerId) ||
            json.GetProperty("present").ValueKind != (present ? JsonValueKind.True : JsonValueKind.False))
            throw new InvalidDataException();
        return true;
    }

    private static BankLoginSession ParseLoginStart(JsonElement json)
    {
        RequireExactKeys(json, "login_id", "expires_at");
        return new(json.GetProperty("login_id").GetGuid(), json.GetProperty("expires_at").GetDateTimeOffset());
    }

    private static BankLoginFrame ParseLoginFrame(JsonElement json)
    {
        RequireExactKeys(json, "seq", "origin", "frame", "state");
        string? frame = json.GetProperty("frame").ValueKind == JsonValueKind.Null
            ? null
            : json.GetProperty("frame").GetString();
        string? state = json.GetProperty("state").GetString();
        if (state is null || !LiveStates.Contains(state))
            throw new InvalidDataException();
        return new(
            json.GetProperty("seq").GetInt64(),
            json.GetProperty("origin").GetString() ?? throw new InvalidDataException(),
            frame,
            state);
    }

    private static BankLoginInputResult ParseLoginInput(JsonElement json)
    {
        RequireExactKeys(json, "seq", "state");
        string? state = json.GetProperty("state").GetString();
        if (state is null || !LiveStates.Contains(state))
            throw new InvalidDataException();
        return new(json.GetProperty("seq").GetInt64(), state);
    }

    private static void RequireExactKeys(JsonElement json, params string[] keys)
    {
        if (json.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException();
        var actual = json.EnumerateObject().Select(item => item.Name).ToHashSet(StringComparer.Ordinal);
        if (actual.Count != keys.Length || keys.Any(key => !actual.Contains(key)))
            throw new InvalidDataException();
    }

    private static void RequireProvider(string providerId)
    {
        if (Catalog.All(item => item.ProviderId != providerId))
            throw new ArgumentException("Unknown provider.", nameof(providerId));
    }

    private static void RequireBrowser(string providerId)
    {
        RequireProvider(providerId);
        if (Catalog.First(item => item.ProviderId == providerId).Kind != "browser")
            throw new ArgumentException("Browser provider required.", nameof(providerId));
    }
}
