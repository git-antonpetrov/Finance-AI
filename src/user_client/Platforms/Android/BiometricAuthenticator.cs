using Android.Hardware.Biometrics;
using Android.OS;
using FinanceAI.Core.Account;
using Application = Android.App.Application;

namespace FinanceAI;

/// <summary>Запрашивает BiometricPrompt. Отмена не снимает блокировку.</summary>
internal sealed class BiometricAuthenticator : IBiometricAuthenticator
{
    public Task<bool> IsAvailableAsync(CancellationToken cancellation)
    {
        if (!OperatingSystem.IsAndroidVersionAtLeast(29))
            return Task.FromResult(false);
        var manager = Application.Context.GetSystemService(Android.Content.Context.BiometricService) as BiometricManager;
        return Task.FromResult(manager != null && manager.CanAuthenticate() == BiometricCode.Success);
    }

    public Task<BiometricOutcome> UnlockAsync(string reason, CancellationToken cancellation)
    {
        var activity = Platform.CurrentActivity;
        if (activity == null || !OperatingSystem.IsAndroidVersionAtLeast(28))
            return Task.FromResult(BiometricOutcome.Unavailable);

        var pending = new TaskCompletionSource<BiometricOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var registration = cancellation.Register(() => pending.TrySetCanceled(cancellation));
        var builder = new BiometricPrompt.Builder(activity);
        builder.SetTitle("Finance AI");
        builder.SetSubtitle(reason);
        builder.SetNegativeButton("Отмена", activity.MainExecutor!, new CancelListener(pending));
        var prompt = builder.Build();
        prompt.Authenticate(new CancellationSignal(), activity.MainExecutor!, new AuthCallback(pending));
        return pending.Task;
    }

    private sealed class AuthCallback(TaskCompletionSource<BiometricOutcome> pending) : BiometricPrompt.AuthenticationCallback
    {
        public override void OnAuthenticationSucceeded(BiometricPrompt.AuthenticationResult? result) =>
            pending.TrySetResult(BiometricOutcome.Succeeded);

        public override void OnAuthenticationError(BiometricErrorCode errorCode, Java.Lang.ICharSequence? errString) =>
            pending.TrySetResult(errorCode is BiometricErrorCode.UserCanceled or BiometricErrorCode.Canceled
                ? BiometricOutcome.Cancelled : BiometricOutcome.Failed);

        public override void OnAuthenticationFailed() { }
    }

    private sealed class CancelListener(TaskCompletionSource<BiometricOutcome> pending) : Java.Lang.Object, Android.Content.IDialogInterfaceOnClickListener
    {
        public void OnClick(Android.Content.IDialogInterface? dialog, int which) =>
            pending.TrySetResult(BiometricOutcome.Cancelled);
    }
}
