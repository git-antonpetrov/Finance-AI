using System.Text.Json;

namespace FinanceAI.Core.Account;

public enum BiometricOutcome
{
    Succeeded,
    Cancelled,
    Unavailable,
    Failed
}

/// <summary>Запрашивает локальную разблокировку ОС. Биометрия не заменяет серверный фактор.</summary>
public interface IBiometricAuthenticator
{
    Task<bool> IsAvailableAsync(CancellationToken cancellation);
    Task<BiometricOutcome> UnlockAsync(string reason, CancellationToken cancellation);
}

/// <summary>Выполняет платформенную церемонию WebAuthn и возвращает JSON ответа.</summary>
public interface IPasskeyBridge
{
    Task<bool> IsAvailableAsync(CancellationToken cancellation);
    Task<JsonElement> CreateAsync(JsonElement options, CancellationToken cancellation);
    Task<JsonElement> GetAsync(JsonElement options, CancellationToken cancellation);
}

/// <summary>Сообщает, что системный провайдер ключей доступа недоступен.</summary>
public sealed class PasskeyUnavailableException(string reason) : InvalidOperationException(reason);

/// <summary>Закрывает вход, если платформенная биометрия недоступна.</summary>
public sealed class UnavailableBiometricAuthenticator : IBiometricAuthenticator
{
    public Task<bool> IsAvailableAsync(CancellationToken cancellation) => Task.FromResult(false);

    public Task<BiometricOutcome> UnlockAsync(string reason, CancellationToken cancellation) =>
        Task.FromResult(BiometricOutcome.Unavailable);
}

/// <summary>Закрывает passkey, если системная церемония недоступна.</summary>
public sealed class UnavailablePasskeyBridge : IPasskeyBridge
{
    public Task<bool> IsAvailableAsync(CancellationToken cancellation) => Task.FromResult(false);

    public Task<JsonElement> CreateAsync(JsonElement options, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        throw new PasskeyUnavailableException("Passkey ceremony is unavailable.");
    }

    public Task<JsonElement> GetAsync(JsonElement options, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        throw new PasskeyUnavailableException("Passkey ceremony is unavailable.");
    }
}

/// <summary>Проверяет, что ответ WebAuthn содержит обязательные поля JSON без секретных журналов.</summary>
public static class PasskeyPayload
{
    /// <summary>Проверяет поля регистрации или входа и возвращает копию ответа WebAuthn.</summary>
    public static JsonElement RequireCredential(JsonElement credential, bool registration)
    {
        if (credential.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException();
        foreach (string key in new[] { "id", "rawId", "type", "response" })
            if (!credential.TryGetProperty(key, out var value) ||
                (key != "response" && value.ValueKind != JsonValueKind.String) ||
                (key != "response" && string.IsNullOrWhiteSpace(value.GetString())))
                throw new InvalidDataException();
        if (credential.GetProperty("type").GetString() != "public-key")
            throw new InvalidDataException();
        var response = credential.GetProperty("response");
        if (response.ValueKind != JsonValueKind.Object ||
            credential.EnumerateObject().Any(p => p.Name switch
            {
                "id" or "rawId" or "type" or "response" => false,
                "authenticatorAttachment" => p.Value.ValueKind != JsonValueKind.String,
                "clientExtensionResults" => p.Value.ValueKind != JsonValueKind.Object,
                _ => true
            }))
            throw new InvalidDataException();
        if (registration)
        {
            if (!HasText(response, "clientDataJSON") || !HasText(response, "attestationObject"))
                throw new InvalidDataException();
        }
        else if (!HasText(response, "clientDataJSON") || !HasText(response, "authenticatorData") ||
            !HasText(response, "signature"))
            throw new InvalidDataException();
        return credential.Clone();
    }

    private static bool HasText(JsonElement value, string name) =>
        value.TryGetProperty(name, out var field) && field.ValueKind == JsonValueKind.String &&
        !string.IsNullOrWhiteSpace(field.GetString());
}
