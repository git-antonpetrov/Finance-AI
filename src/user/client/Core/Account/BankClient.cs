using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using FinanceAI.Core.Transport;

namespace FinanceAI.Core.Account;

public sealed record BankDefinition(string ProviderId, string Name);
public sealed record BankConnection(BankDefinition Bank, bool Connected);
public sealed record BankListResult(IReadOnlyList<BankConnection> Banks, bool PromptFirstBank);

public sealed class BankClient(SessionCoordinator session)
{
    private static readonly IReadOnlyDictionary<string, BankDefinition> Catalog =
        new Dictionary<string, BankDefinition>(StringComparer.Ordinal)
        {
            ["tbank_web"] = new("tbank_web", "Т-Банк"),
            ["sber_web"] = new("sber_web", "Сбер"),
            ["alfa_web"] = new("alfa_web", "Альфа-Банк"),
            ["vtb_web"] = new("vtb_web", "ВТБ")
        };

    public Task<BankListResult> ListAsync(CancellationToken cancellation = default) =>
        CallAsync("/user/v1/banks/list", new JsonObject(), ParseList, cancellation);

    public Task AddAsync(string providerId, CancellationToken cancellation = default) =>
        MutateAsync("/user/v1/banks/add", providerId, cancellation);

    public Task RemoveAsync(string providerId, CancellationToken cancellation = default) =>
        MutateAsync("/user/v1/banks/remove", providerId, cancellation);

    public Task DismissOnboardingAsync(CancellationToken cancellation = default) =>
        CallAsync("/user/v1/banks/onboarding/dismiss", new JsonObject(), json =>
        {
            if (json.ValueKind != JsonValueKind.Object || json.EnumerateObject().Count() != 1 ||
                !json.TryGetProperty("prompt_first_bank", out var prompt) || prompt.ValueKind != JsonValueKind.False)
                throw new InvalidDataException();
            return true;
        }, cancellation);

    private Task MutateAsync(string path, string providerId, CancellationToken cancellation)
    {
        if (!Catalog.ContainsKey(providerId)) throw new ArgumentException("Unknown bank.", nameof(providerId));
        return CallAsync(path, new JsonObject { ["provider_id"] = providerId }, json =>
        {
            if (json.ValueKind != JsonValueKind.Object || json.EnumerateObject().Count() != 2 ||
                !json.TryGetProperty("provider_id", out var id) || id.ValueKind != JsonValueKind.String || !id.ValueEquals(providerId) ||
                !json.TryGetProperty("present", out var present) ||
                present.ValueKind != (path.EndsWith("/add", StringComparison.Ordinal) ? JsonValueKind.True : JsonValueKind.False))
                throw new InvalidDataException();
            return true;
        }, cancellation);
    }

    private async Task<T> CallAsync<T>(string path, JsonObject body, Func<JsonElement, T> parse,
        CancellationToken cancellation)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(body, AccountJson.Default.JsonObject);
        Guid requestId = Guid.NewGuid();
        return await session.RunAsync(async (api, tokens, token) =>
        {
            async Task<HttpResponseMessage> Send(TokenPair pair) =>
                await api.SendAsync(HttpMethod.Post, path, requestId, payload, pair.Access, token);
            HttpResponseMessage response;
            try { response = await Send(tokens); }
            catch (HttpRequestException) { response = await Send(tokens); }
            using (response)
            {
                if (response.StatusCode == HttpStatusCode.Unauthorized)
                {
                    var next = await session.RefreshAsync(tokens, token);
                    requestId = Guid.NewGuid();
                    using var retry = await Send(next);
                    return parse(await ReadAsync(retry, token));
                }
                return parse(await ReadAsync(response, token));
            }
        }, cancellation);
    }

    private static async Task<JsonElement> ReadAsync(HttpResponseMessage response, CancellationToken cancellation)
    {
        if (!response.IsSuccessStatusCode) throw await AccountFault.FromAsync(response, cancellation);
        using var document = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(cancellation),
            new JsonDocumentOptions { AllowDuplicateProperties = false });
        return document.RootElement.Clone();
    }

    /// <summary>Дополняет сохранённые банки доступными вариантами в порядке локального каталога.</summary>
    private static BankListResult ParseList(JsonElement json)
    {
        if (json.ValueKind != JsonValueKind.Object || json.EnumerateObject().Count() != 2 ||
            !json.TryGetProperty("banks", out var banks) || banks.ValueKind != JsonValueKind.Array ||
            !json.TryGetProperty("prompt_first_bank", out var prompt) ||
            prompt.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            throw new InvalidDataException();

        var saved = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in banks.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object || item.EnumerateObject().Count() != 3 ||
                !item.TryGetProperty("provider_id", out var id) || id.ValueKind != JsonValueKind.String ||
                !Catalog.TryGetValue(id.GetString()!, out var bank) || !saved.Add(bank.ProviderId) ||
                !item.TryGetProperty("label", out var label) || label.ValueKind != JsonValueKind.String ||
                !label.ValueEquals(bank.Name) || !item.TryGetProperty("status", out var status) ||
                status.ValueKind != JsonValueKind.String || !status.ValueEquals("saved"))
                throw new InvalidDataException();
        }
        if (prompt.GetBoolean() && saved.Count != 0) throw new InvalidDataException();
        return new(Catalog.Values.Select(bank => new BankConnection(bank, saved.Contains(bank.ProviderId))).ToArray(),
            prompt.GetBoolean());
    }
}
