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
        CallAsync("/user/v1/banks/onboarding/dismiss", new JsonObject(), _ => true, cancellation);

    private Task MutateAsync(string path, string providerId, CancellationToken cancellation)
    {
        if (!Catalog.ContainsKey(providerId)) throw new ArgumentException("Unknown bank.", nameof(providerId));
        return CallAsync(path, new JsonObject { ["provider_id"] = providerId }, _ => true, cancellation);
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
        return JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsByteArrayAsync(cancellation));
    }

    private static BankListResult ParseList(JsonElement json)
    {
        if (json.ValueKind != JsonValueKind.Object || !json.TryGetProperty("banks", out var banks) ||
            !json.TryGetProperty("prompt_first_bank", out var prompt) || prompt.ValueKind is not JsonValueKind.True and not JsonValueKind.False)
            throw new InvalidDataException();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<BankConnection>();
        foreach (var item in banks.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object || !item.TryGetProperty("provider_id", out var id) ||
                id.ValueKind != JsonValueKind.String || !item.TryGetProperty("connected", out var connected) ||
                connected.ValueKind is not JsonValueKind.True and not JsonValueKind.False ||
                item.EnumerateObject().Any(p => p.Name is not ("provider_id" or "connected"))) throw new InvalidDataException();
            string key = id.GetString()!;
            if (!Catalog.TryGetValue(key, out var bank) || !seen.Add(key)) throw new InvalidDataException();
            result.Add(new(bank, connected.GetBoolean()));
        }
        if (prompt.GetBoolean() && result.Any(x => x.Connected)) throw new InvalidDataException();
        return new(result, prompt.GetBoolean());
    }
}
