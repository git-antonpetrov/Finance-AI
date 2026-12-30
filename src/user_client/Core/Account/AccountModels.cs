using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace FinanceAI.Core.Account;

[JsonSerializable(typeof(AccountSnapshot))]
[JsonSerializable(typeof(ContactRecord))]
[JsonSerializable(typeof(FactorRecord))]
[JsonSerializable(typeof(DeviceRecord))]
[JsonSerializable(typeof(SessionChallenge))]
[JsonSerializable(typeof(AccessGrant))]
[JsonSerializable(typeof(FactorSetup))]
[JsonSerializable(typeof(BackupSet))]
[JsonSerializable(typeof(BackupCode))]
[JsonSerializable(typeof(TokenResponse))]
[JsonSerializable(typeof(SessionRecord))]
[JsonSerializable(typeof(LockPreference))]
[JsonSerializable(typeof(JsonElement))]
[JsonSerializable(typeof(JsonObject))]
[JsonSerializable(typeof(JsonArray))]
internal sealed partial class AccountJson : JsonSerializerContext;

public sealed record ContactRecord(string Channel, string Value, bool Verified);

public sealed record FactorRecord(Guid FactorId, string Method, DateTimeOffset CreatedAt);

public sealed record DeviceRecord(Guid DeviceId, bool Current, DateTimeOffset CreatedAt, DateTimeOffset NotAfter);

public sealed record AccountSnapshot(string Subject, string? Login, ContactRecord[] Contacts, FactorRecord[] Factors,
    int BackupRemaining, DeviceRecord[] Devices);

public sealed record SessionChallenge(Guid ChallengeId, string[] Methods, JsonElement? Options, DateTimeOffset ExpiresAt);

public sealed record AccessGrant(Guid GrantId, DateTimeOffset ExpiresAt, string Action);

public sealed record FactorSetup(Guid SetupId, string Method, DateTimeOffset ExpiresAt, string? Uri, JsonElement? Options);

public sealed record BackupCode(int Number, string Code);

public sealed record BackupSet(Guid SetId, BackupCode[] Codes, int VerifyNumber, DateTimeOffset ExpiresAt);

public sealed record TokenResponse(string AccessToken, string RefreshToken, string TokenType);

public sealed record SessionRecord(string Subject, string Access, string Refresh);

public sealed record LockPreference(bool BiometricEnabled);

public sealed record EnrollmentSnapshot(Guid AttemptId, string Phase, string? Purpose, DateTimeOffset? ExpiresAt,
    DateTimeOffset? ResendAt, string? ConsentVersion, JsonElement Data, Guid? DeviceId);

public sealed record SignInResult(bool Completed, SessionChallenge? Challenge, TokenResponse? Tokens, string? Subject);

/// <summary>Разбирает ответы контракта и отвергает лишние или отсутствующие обязательные поля.</summary>
public static class AccountParser
{
    public static TokenResponse Tokens(JsonElement json)
    {
        if (json.GetProperty("token_type").GetString() != "bearer")
            throw new InvalidDataException();
        return new(json.GetProperty("access_token").GetString()!, json.GetProperty("refresh_token").GetString()!, "bearer");
    }

    public static SessionChallenge Challenge(JsonElement json) => new(
        json.GetProperty("challenge_id").GetGuid(),
        json.GetProperty("methods").EnumerateArray().Select(item => item.GetString()!).ToArray(),
        json.TryGetProperty("options", out var options) ? options.Clone() : null,
        json.GetProperty("expires_at").GetDateTimeOffset());

    public static AccessGrant Grant(JsonElement json, string action) =>
        new(json.GetProperty("grant_id").GetGuid(), json.GetProperty("expires_at").GetDateTimeOffset(), action);

    public static AccountSnapshot Account(JsonElement json) => new(
        json.GetProperty("subject").GetString()!,
        json.TryGetProperty("login", out var login) && login.ValueKind != JsonValueKind.Null ? login.GetString() : null,
        json.GetProperty("contacts").EnumerateArray().Select(item => new ContactRecord(
            item.GetProperty("channel").GetString()!, item.GetProperty("value").GetString()!,
            item.GetProperty("verified").GetBoolean())).ToArray(),
        json.GetProperty("factors").EnumerateArray().Select(item => new FactorRecord(
            item.GetProperty("factor_id").GetGuid(), item.GetProperty("method").GetString()!,
            item.GetProperty("created_at").GetDateTimeOffset())).ToArray(),
        json.GetProperty("backup_remaining").GetInt32(),
        json.GetProperty("devices").EnumerateArray().Select(item => new DeviceRecord(
            item.GetProperty("device_id").GetGuid(), item.GetProperty("current").GetBoolean(),
            item.GetProperty("created_at").GetDateTimeOffset(),
            item.GetProperty("not_after").GetDateTimeOffset())).ToArray());

    public static FactorSetup Setup(JsonElement json) => new(
        json.GetProperty("setup_id").GetGuid(),
        json.GetProperty("method").GetString()!,
        json.GetProperty("expires_at").GetDateTimeOffset(),
        json.TryGetProperty("uri", out var uri) ? uri.GetString() : null,
        json.TryGetProperty("options", out var options) ? options.Clone() : null);

    public static BackupSet Backup(JsonElement json) => new(
        json.GetProperty("set_id").GetGuid(),
        json.GetProperty("codes").EnumerateArray().Select(item => new BackupCode(
            item.GetProperty("number").GetInt32(), item.GetProperty("code").GetString()!)).ToArray(),
        json.GetProperty("verify_number").GetInt32(),
        json.GetProperty("expires_at").GetDateTimeOffset());

    public static EnrollmentSnapshot Enrollment(JsonElement json, string? purpose)
    {
        JsonElement data = json.TryGetProperty("data", out var payload) ? payload.Clone() : default;
        return new(
            json.GetProperty("attempt_id").GetGuid(),
            json.GetProperty("state").GetString()!,
            purpose,
            json.TryGetProperty("expires_at", out var expires) && expires.ValueKind != JsonValueKind.Null
                ? expires.GetDateTimeOffset() : null,
            json.TryGetProperty("resend_at", out var resend) && resend.ValueKind != JsonValueKind.Null
                ? resend.GetDateTimeOffset() : null,
            json.TryGetProperty("consent_version", out var consent) && consent.ValueKind != JsonValueKind.Null
                ? consent.GetString() : null,
            data,
            json.TryGetProperty("device_id", out var device) ? device.GetGuid() : null);
    }

    /// <summary>Проверяет, что объект содержит только ожидаемые ключи контракта.</summary>
    public static void RequireKeys(JsonElement json, params string[] keys)
    {
        if (json.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException();
        var actual = json.EnumerateObject().Select(item => item.Name).ToHashSet(StringComparer.Ordinal);
        foreach (string key in keys)
            if (!actual.Contains(key))
                throw new InvalidDataException();
    }
}
