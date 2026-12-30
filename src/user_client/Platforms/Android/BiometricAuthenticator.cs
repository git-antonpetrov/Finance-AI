using Android.Hardware.Biometrics;
using Android.OS;
using FinanceAI.Core.Account;
using System.Runtime.Versioning;
using Application = Android.App.Application;

namespace FinanceAI;

/// <summary>Запрашивает BiometricPrompt. Отмена не снимает блокировку.</summary>
internal sealed class BiometricAuthenticator : IBiometricAuthenticator
{
    public Task<bool> IsAvailableAsync(CancellationToken cancellation)
    {
        if (!OperatingSystem.IsAndroidVersionAtLeast(29))
            return Task.FromResult(false);
        return Task.FromResult(CanAuthenticate());
    }

    [SupportedOSPlatform("android29.0")]
    private static bool CanAuthenticate()
    {
        var manager = Application.Context.GetSystemService(Android.Content.Context.BiometricService) as BiometricManager;
        if (manager == null)
            return false;
        BiometricCode status = OperatingSystem.IsAndroidVersionAtLeast(30)
            ? manager.CanAuthenticate((int)BiometricManagerAuthenticators.BiometricStrong)
            : manager.CanAuthenticate();
        return status == BiometricCode.Success;
    }

    public async Task<BiometricOutcome> UnlockAsync(string reason, CancellationToken cancellation)
    {
        var activity = Platform.CurrentActivity;
        if (activity == null || !OperatingSystem.IsAndroidVersionAtLeast(28))
            return BiometricOutcome.Unavailable;
        return await PromptAsync(activity, reason, cancellation);
    }

    [SupportedOSPlatform("android28.0")]
    private static async Task<BiometricOutcome> PromptAsync(Android.App.Activity activity, string reason,
        CancellationToken cancellation)
    {
        var pending = new TaskCompletionSource<BiometricOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        var signal = new CancellationSignal();
        var registration = cancellation.Register(() =>
        {
            signal.Cancel();
            pending.TrySetCanceled(cancellation);
        });
        try
        {
            var builder = new BiometricPrompt.Builder(activity);
            builder.SetTitle("Finance AI");
            builder.SetSubtitle(reason);
            builder.SetNegativeButton("Отмена", activity.MainExecutor!, new CancelListener(pending));
            builder.Build()!.Authenticate(signal, activity.MainExecutor!, new AuthCallback(pending));
            return await pending.Task.ConfigureAwait(false);
        }
        finally
        {
            registration.Dispose();
            signal.Dispose();
        }
    }

    [SupportedOSPlatform("android28.0")]
    private sealed class AuthCallback(TaskCompletionSource<BiometricOutcome> pending) : BiometricPrompt.AuthenticationCallback
    {
        public override void OnAuthenticationSucceeded(BiometricPrompt.AuthenticationResult? result) =>
            pending.TrySetResult(BiometricOutcome.Succeeded);

        public override void OnAuthenticationError(BiometricErrorCode errorCode, Java.Lang.ICharSequence? errString) =>
            pending.TrySetResult(errorCode is BiometricErrorCode.UserCanceled or BiometricErrorCode.Canceled
                ? BiometricOutcome.Cancelled : BiometricOutcome.Failed);

        public override void OnAuthenticationFailed() { }
    }

    [SupportedOSPlatform("android28.0")]
    private sealed class CancelListener(TaskCompletionSource<BiometricOutcome> pending) : Java.Lang.Object, Android.Content.IDialogInterfaceOnClickListener
    {
        public void OnClick(Android.Content.IDialogInterface? dialog, int which) =>
            pending.TrySetResult(BiometricOutcome.Cancelled);
    }
}
