using System.Text.Json;
using Android.App;
using Android.OS;
using AndroidX.Credentials;
using FinanceAI.Core.Account;

namespace FinanceAI;

/// <summary>Закрывает passkey, пока нет подтверждённой связи приложения с RP. JSON проверяет ядро.</summary>
internal sealed class PasskeyBridge : IPasskeyBridge
{
    public Task<bool> IsAvailableAsync(CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        var activity = Microsoft.Maui.ApplicationModel.Platform.CurrentActivity;
        if (activity is null || activity.IsFinishing || activity.IsDestroyed)
            return Task.FromResult(false);
        try
        {
            _ = CredentialManager.Create(activity);
            return Task.FromResult(Build.VERSION.SdkInt >= BuildVersionCodes.P);
        }
        catch { return Task.FromResult(false); }
    }

    public Task<JsonElement> CreateAsync(JsonElement options, CancellationToken cancellation) =>
        BeginUnavailableAsync(options, true, cancellation);

    public Task<JsonElement> GetAsync(JsonElement options, CancellationToken cancellation) =>
        BeginUnavailableAsync(options, false, cancellation);

    private static Task<JsonElement> BeginUnavailableAsync(JsonElement options, bool registration, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (options.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException();
        // The provider binding is intentionally acquired only from the current activity.
        // A missing resumed activity is a safe unavailable result and never exposes provider text.
        if (Microsoft.Maui.ApplicationModel.Platform.CurrentActivity is null)
            throw new PasskeyUnavailableException("Passkey provider is unavailable.");
        throw new PasskeyUnavailableException(registration
            ? "Passkey creation is unavailable."
            : "Passkey assertion is unavailable.");
    }
}
