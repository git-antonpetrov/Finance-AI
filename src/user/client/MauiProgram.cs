using FinanceAI.Core.Account;
using FinanceAI.Core.Analytics;
using FinanceAI.Core.Chat;
using FinanceAI.Core.Transport;
using FinanceAI.Features.Account;

namespace FinanceAI;

public static class MauiProgram
{
    public static MauiApp CreateMauiApp()
    {
        var builder = MauiApp.CreateBuilder().UseMauiApp<App>();
        builder.Services.AddSingleton<IProtectedStore, ProtectedStore>();
        builder.Services.AddSingleton<IKeyStore, DeviceIdentity>();
        builder.Services.AddSingleton(_ => Endpoints.FromAssembly(typeof(MauiProgram).Assembly));
        builder.Services.AddSingleton<EnrollmentClient>();
        builder.Services.AddSingleton<RequestJournal>();
        builder.Services.AddSingleton<SessionCoordinator>();
        builder.Services.AddSingleton<IBiometricAuthenticator, BiometricAuthenticator>();
        builder.Services.AddSingleton<IPasskeyBridge, PasskeyBridge>();
        builder.Services.AddSingleton<OnboardingCoordinator>();
        builder.Services.AddSingleton<SignInCoordinator>();
        builder.Services.AddSingleton<UserAccountClient>();
        builder.Services.AddSingleton<BankClient>();
        builder.Services.AddSingleton<BankCoordinator>();
        builder.Services.AddSingleton<LocalLock>();
        builder.Services.AddSingleton<OwnerTransport>();
        builder.Services.AddSingleton<DecisionJournal>();
        builder.Services.AddSingleton<ChatClient>();
        builder.Services.AddSingleton<ChatCoordinator>();
        builder.Services.AddSingleton<AnalyticsClient>();
        builder.Services.AddSingleton<AnalyticsCoordinator>();
        builder.Services.AddSingleton(provider => new AccountWorkspace
        {
            Enrollment = provider.GetRequiredService<EnrollmentClient>(),
            Session = provider.GetRequiredService<SessionCoordinator>(),
            Onboarding = provider.GetRequiredService<OnboardingCoordinator>(),
            SignIn = provider.GetRequiredService<SignInCoordinator>(),
            Account = provider.GetRequiredService<UserAccountClient>(),
            Lock = provider.GetRequiredService<LocalLock>(),
            Biometric = provider.GetRequiredService<IBiometricAuthenticator>(),
            Passkeys = provider.GetRequiredService<IPasskeyBridge>(),
            Banks = provider.GetRequiredService<BankCoordinator>()
        });
        return builder.Build();
    }
}
