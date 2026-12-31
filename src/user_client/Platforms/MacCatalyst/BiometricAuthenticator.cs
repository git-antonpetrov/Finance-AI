using FinanceAI.Core.Account;
using LocalAuthentication;

namespace FinanceAI;

/// <summary>Запрашивает локальную аутентификацию Mac Catalyst. Отмена не снимает блокировку.</summary>
internal sealed class BiometricAuthenticator : IBiometricAuthenticator
{
    public Task<bool> IsAvailableAsync(CancellationToken cancellation)
    {
        using var context = new LAContext();
        return Task.FromResult(context.CanEvaluatePolicy(LAPolicy.DeviceOwnerAuthentication, out _));
    }

    public async Task<BiometricOutcome> UnlockAsync(string reason, CancellationToken cancellation)
    {
        using var context = new LAContext();
        if (!context.CanEvaluatePolicy(LAPolicy.DeviceOwnerAuthentication, out _))
            return BiometricOutcome.Unavailable;
        var (ok, error) = await context.EvaluatePolicyAsync(LAPolicy.DeviceOwnerAuthentication, reason);
        if (ok)
            return BiometricOutcome.Succeeded;
        if (error is not null && (long)error.Code is (long)LAStatus.UserCancel or (long)LAStatus.SystemCancel or (long)LAStatus.AppCancel)
            return BiometricOutcome.Cancelled;
        return BiometricOutcome.Failed;
    }
}
