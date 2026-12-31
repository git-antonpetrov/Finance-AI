using System.Net;
using System.Text.Json;

namespace FinanceAI.Core.Account;

/// <summary>Описывает отказ пользовательского или регистрационного API без раскрытия внутренних причин.</summary>
public sealed class AccountFault : Exception
{
    public int Status { get; }
    public string Detail { get; }
    public int? RetryAfterSeconds { get; }

    public AccountFault(int status, string detail, int? retryAfterSeconds = null)
        : base(PublicMessage(status, detail, retryAfterSeconds))
    {
        Status = status;
        Detail = detail;
        RetryAfterSeconds = retryAfterSeconds;
    }

    /// <summary>Читает код, detail и Retry-After. Неизвестное тело заменяет общим отказом.</summary>
    public static async Task<AccountFault> FromAsync(HttpResponseMessage response, CancellationToken cancellation)
    {
        string detail = "unavailable";
        try
        {
            var json = JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsByteArrayAsync(cancellation));
            if (json.ValueKind == JsonValueKind.Object && json.TryGetProperty("detail", out var value) &&
                value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 } text)
                detail = text;
            else if (json.ValueKind == JsonValueKind.Object && json.TryGetProperty("state", out var state) &&
                state.GetString() is { Length: > 0 } named)
                detail = named;
        }
        catch (JsonException) { }

        int? retry = null;
        if (response.Headers.RetryAfter?.Delta is { } delta)
            retry = Math.Max(1, (int)Math.Ceiling(delta.TotalSeconds));
        else if (response.Headers.TryGetValues("Retry-After", out var values) &&
            int.TryParse(values.FirstOrDefault(), out int seconds) && seconds > 0)
            retry = seconds;

        return new((int)response.StatusCode, detail, retry);
    }

    /// <summary>Возвращает общее сообщение, которое не подтверждает существование учётной записи.</summary>
    public static string PublicMessage(int status, string detail, int? retryAfterSeconds)
    {
        if (detail == "delivery_unknown")
            return "Не удалось подтвердить доставку кода. Запроси новый код позже.";
        if (status == 429 || detail == "rate_limited")
            return retryAfterSeconds is { } wait
                ? $"Слишком много попыток. Повтори через {wait} с."
                : "Слишком много попыток. Повтори позже.";
        if (status == 409 && detail is "state_conflict" or "request_conflict")
            return "Действие сейчас недоступно. Проверь статус и повтори.";
        if (status == 409)
            return "Нельзя выполнить действие: это последний обязательный фактор или конфликт состояния.";
        if (status == 410 || detail == "expired")
            return "Срок подтверждения истёк. Начни шаг заново.";
        if (status is 401 or 403 || detail is "invalid_proof" or "proof_required")
            return "Не удалось подтвердить данные. Проверь ввод и повтори.";
        if (status == 404)
            return "Не удалось подтвердить данные. Проверь ввод и повтори.";
        if (status is 503 || detail is "delivery_unavailable" or "issuer_unavailable")
            return "Сервис временно недоступен. Повтори позже.";
        return "Не удалось выполнить запрос. Проверь данные и повтори.";
    }

    public bool RequiresStatus => Status is 0 || Detail is "unavailable" or "delivery_unknown";
}

/// <summary>Проверяет пароль, контакт и одноразовый код по правилам контракта.</summary>
public static class AccountRules
{
    public const int PasswordMin = 12;
    public const int PasswordMax = 512;

    /// <summary>Считает Unicode-скаляры без нормализации и обрезки.</summary>
    public static int ScalarCount(string value) => value.EnumerateRunes().Count();

    public static bool IsPassword(string? value) =>
        value != null && ScalarCount(value) is >= PasswordMin and <= PasswordMax;

    public static bool IsLogin(string? value) =>
        !string.IsNullOrWhiteSpace(value) && ScalarCount(value.Trim()) is > 0 and <= 320;

    public static bool IsContact(string channel, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return false;
        if (channel == "email")
            return value.Contains('@') && value.IndexOf('@') > 0 && value.IndexOf('@') < value.Length - 1 &&
                !value.Contains(' ') && ScalarCount(value) <= 320;
        if (channel == "sms")
            return value.Length is >= 8 and <= 16 && value[0] == '+' && value.Skip(1).All(char.IsAsciiDigit);
        return false;
    }

    public static bool IsOtp(string? value) => value is { Length: 6 } && value.All(char.IsAsciiDigit);

    /// <summary>Строит локальную маску из ввода пользователя, не запрашивая сервер.</summary>
    public static string MaskContact(string channel, string value)
    {
        if (channel == "email")
        {
            int at = value.IndexOf('@');
            if (at <= 0)
                return "***";
            string name = value[..at];
            string visible = name.Length == 1 ? "*" : name[0] + new string('*', Math.Min(3, name.Length - 1));
            return visible + value[at..];
        }
        if (value.Length <= 4)
            return "****";
        return value[..2] + new string('*', value.Length - 4) + value[^2..];
    }
}
