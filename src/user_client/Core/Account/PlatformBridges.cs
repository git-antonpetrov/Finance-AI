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

    public Task<JsonElement> CreateAsync(JsonElement options, CancellationToken cancellation) =>
        throw new InvalidOperationException("Passkey ceremony is unavailable.");

    public Task<JsonElement> GetAsync(JsonElement options, CancellationToken cancellation) =>
        throw new InvalidOperationException("Passkey ceremony is unavailable.");
}

/// <summary>Проверяет, что ответ WebAuthn содержит обязательные поля JSON без секретных журналов.</summary>
public static class PasskeyPayload
{
    public static JsonElement RequireCredential(JsonElement credential, bool registration)
    {
        if (credential.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException();
        foreach (string key in new[] { "id", "rawId", "type", "response" })
            if (!credential.TryGetProperty(key, out _))
                throw new InvalidDataException();
        if (credential.GetProperty("type").GetString() != "public-key")
            throw new InvalidDataException();
        var response = credential.GetProperty("response");
        if (registration)
        {
            if (!response.TryGetProperty("clientDataJSON", out _) || !response.TryGetProperty("attestationObject", out _))
                throw new InvalidDataException();
        }
        else if (!response.TryGetProperty("clientDataJSON", out _) || !response.TryGetProperty("authenticatorData", out _) ||
            !response.TryGetProperty("signature", out _))
            throw new InvalidDataException();
        return credential.Clone();
    }
}
