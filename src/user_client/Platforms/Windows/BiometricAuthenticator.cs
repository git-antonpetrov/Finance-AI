using FinanceAI.Core.Account;
using Windows.Security.Credentials.UI;

namespace FinanceAI;

/// <summary>Запрашивает Windows Hello или PIN. Отказ и отмена оставляют приложение закрытым.</summary>
internal sealed class BiometricAuthenticator : IBiometricAuthenticator
{
    public async Task<bool> IsAvailableAsync(CancellationToken cancellation)
    {
        var availability = await UserConsentVerifier.CheckAvailabilityAsync();
        return availability == UserConsentVerifierAvailability.Available;
    }

    public async Task<BiometricOutcome> UnlockAsync(string reason, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        var result = await UserConsentVerifier.RequestVerificationAsync(reason);
        return result switch
        {
            UserConsentVerificationResult.Verified => BiometricOutcome.Succeeded,
            UserConsentVerificationResult.Canceled => BiometricOutcome.Cancelled,
            UserConsentVerificationResult.DeviceNotPresent or UserConsentVerificationResult.NotConfiguredForUser
                or UserConsentVerificationResult.DisabledByPolicy => BiometricOutcome.Unavailable,
            _ => BiometricOutcome.Failed
        };
    }
}
