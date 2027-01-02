using System.Text.Json;
using FinanceAI.Core.Account;

namespace FinanceAI;

/// <summary>Закрывает passkey, пока системный WebAuthn не подтверждён для RP. JSON проверяет ядро.</summary>
internal sealed class PasskeyBridge : IPasskeyBridge
{
    public Task<bool> IsAvailableAsync(CancellationToken cancellation) => Task.FromResult(false);

    public Task<JsonElement> CreateAsync(JsonElement options, CancellationToken cancellation) =>
        throw new InvalidOperationException("Passkey ceremony is unavailable.");

    public Task<JsonElement> GetAsync(JsonElement options, CancellationToken cancellation) =>
        throw new InvalidOperationException("Passkey ceremony is unavailable.");
}
