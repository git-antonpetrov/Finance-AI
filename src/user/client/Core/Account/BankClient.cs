using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using FinanceAI.Core.Transport;

namespace FinanceAI.Core.Account;

public sealed record BankDefinition(string ProviderId, string Name);
public sealed record BankConnection(BankDefinition Bank, bool Connected, string State = "absent", long Generation = 0, DateTimeOffset? ExpiresAt = null);
public sealed record BankListResult(IReadOnlyList<BankConnection> Banks, bool PromptFirstBank, bool EntitlementsReady = false);

public sealed class BankClient(SessionCoordinator session)
{
    public const string Disclosure = "Пароль и код из СМС не сохраняются и не передаются модели; на сервере в изолированном профиле хранится только зашифрованная браузерная сессия банка, которую можно удалить в любой момент.";
    public static readonly IReadOnlyList<BankDefinition> Catalog = new[] { new BankDefinition("tbank_web", "Т-Банк"), new("sber_web", "Сбер"), new("alfa_web", "Альфа-Банк"), new("vtb_web", "ВТБ"), new("tinvest_mcp", "Т-Инвестиции") };
    private static readonly Regex TokenPattern = new("^[A-Za-z0-9._~+/-]+=*$", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    public static bool IsValidToken(string? token) => token is not null && token.Length is >= 1 and <= 4096 && Encoding.ASCII.GetByteCount(token) == token.Length && TokenPattern.IsMatch(token);
    public static string StatusLabel(string state) => state switch { "ready" => "Готово", "login_required" or "auth_required" => "Требуется вход в банк", "token_required" => "Требуется токен", "verifying" or "publishing" => "Подключается…", "revoking" => "Отключается…", "saved" => "Сохранён", "unavailable" => "Недоступен", _ => "Недоступен" };

    public async Task<BankListResult> ListAsync(CancellationToken cancellation = default) => await LiveOrLegacyAsync("/user/v1/banks/live/list", new JsonObject(), ParseLiveList, "/user/v1/banks/list", ParseLegacyList, cancellation);
    public Task AddAsync(string providerId, CancellationToken cancellation = default) => ConnectAsync(providerId, 1, cancellation);
    public Task RemoveAsync(string providerId, CancellationToken cancellation = default) => DisconnectAsync(providerId, 1, cancellation);
    public Task DismissOnboardingAsync(CancellationToken cancellation = default) => CallAsync("/user/v1/banks/onboarding/dismiss", new JsonObject(), static j => j.GetProperty("prompt_first_bank").ValueKind == JsonValueKind.False, cancellation, true);
    public Task ConnectAsync(string providerId, long generation, CancellationToken cancellation = default) => MutateLiveAsync("/user/v1/banks/live/connect", providerId, generation, cancellation);
    public Task DisconnectAsync(string providerId, long generation, CancellationToken cancellation = default) => MutateLiveAsync("/user/v1/banks/live/disconnect", providerId, generation, cancellation);
    public Task SubmitTokenAsync(long generation, string token, CancellationToken cancellation = default) { if (!IsValidToken(token)) throw new ArgumentException("Invalid token.", nameof(token)); return CallAsync("/user/v1/banks/live/token", new JsonObject { ["provider_id"] = "tinvest_mcp", ["generation"] = generation, ["token"] = token }, static j => j.GetProperty("state").GetString() == "verifying", cancellation, false); }
    public Task<JsonElement> StartLoginAsync(string providerId, long generation, CancellationToken cancellation = default) => CallAsync("/user/v1/banks/live/login/start", new JsonObject { ["provider_id"] = providerId, ["generation"] = generation }, static j => j, cancellation, false);
    public Task<JsonElement> SendLoginInputAsync(string providerId, long generation, string loginId, long seq, JsonObject @event, CancellationToken cancellation = default) => CallAsync("/user/v1/banks/live/login/input", new JsonObject { ["provider_id"] = providerId, ["generation"] = generation, ["login_id"] = loginId, ["seq"] = seq, ["event"] = @event }, static j => j, cancellation, false);

    private Task MutateLiveAsync(string path, string providerId, long generation, CancellationToken ct) { if (Catalog.All(x => x.ProviderId != providerId)) throw new ArgumentException("Unknown provider.", nameof(providerId)); return CallAsync(path, new JsonObject { ["provider_id"] = providerId, ["generation"] = generation }, static j => j, ct, false); }
    private async Task<T> LiveOrLegacyAsync<T>(string livePath, JsonObject body, Func<JsonElement,T> liveParse, string legacyPath, Func<JsonElement,T> legacyParse, CancellationToken ct) { try { return await CallAsync(livePath, body, liveParse, ct, true); } catch (AccountFault e) when (e.Status == 404) { return await CallAsync(legacyPath, body, legacyParse, ct, true); } }
    private async Task<T> CallAsync<T>(string path, JsonObject body, Func<JsonElement,T> parse, CancellationToken ct, bool retryTransport) { var payload = JsonSerializer.SerializeToUtf8Bytes(body); var requestId = Guid.NewGuid(); return await session.RunAsync(async (api,tokens,token) => { async Task<HttpResponseMessage> Send(TokenPair p) => await api.SendAsync(HttpMethod.Post,path,requestId,payload,p.Access,token); HttpResponseMessage response; try { response = await Send(tokens); } catch (HttpRequestException) when (retryTransport) { response = await Send(tokens); } using(response) { if(response.StatusCode == HttpStatusCode.Unauthorized) { var next=await session.RefreshAsync(tokens,token); requestId=Guid.NewGuid(); using var refreshed=await Send(next); return parse(await ReadAsync(refreshed,token)); } return parse(await ReadAsync(response,token)); } }, ct); }
    private static async Task<JsonElement> ReadAsync(HttpResponseMessage response, CancellationToken ct) { if(!response.IsSuccessStatusCode) throw await AccountFault.FromAsync(response,ct); using var d=JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct)); return d.RootElement.Clone(); }
    private static BankListResult ParseLiveList(JsonElement j) { var providers=j.GetProperty("providers").EnumerateArray().ToArray(); var list=Catalog.Select(c => { var p=providers.SingleOrDefault(x=>x.GetProperty("provider_id").GetString()==c.ProviderId); var state=p.ValueKind==JsonValueKind.Undefined?"absent":p.GetProperty("state").GetString()!; return new BankConnection(c,state!="absent",state,p.ValueKind==JsonValueKind.Undefined?0:p.GetProperty("generation").GetInt64()); }).ToArray(); return new(list,j.GetProperty("prompt_first_bank").GetBoolean(),j.GetProperty("entitlements_ready").GetBoolean()); }
    private static BankListResult ParseLegacyList(JsonElement j) { var saved=j.GetProperty("banks").EnumerateArray().Select(x=>x.GetProperty("provider_id").GetString()).ToHashSet(); return new(Catalog.Select(c=>new BankConnection(c,saved.Contains(c.ProviderId),saved.Contains(c.ProviderId)?"saved":"absent")).ToArray(),j.GetProperty("prompt_first_bank").GetBoolean()); }
}
