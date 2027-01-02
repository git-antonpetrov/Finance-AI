using FinanceAI.Core.Account;
using FinanceAI.Core.Transport;

namespace FinanceAI.Features.Account;

public enum WorkspaceGate
{
    Preparing,
    Onboarding,
    SignIn,
    Recovery,
    Locked,
    BankPrompt,
    Ready
}

/// <summary>Хранит текущий шаг онбординга, входа и настроек без секретов в журнале.</summary>
public sealed class AccountWorkspace
{
    public required EnrollmentClient Enrollment { get; init; }
    public required SessionCoordinator Session { get; init; }
    public required OnboardingCoordinator Onboarding { get; init; }
    public required SignInCoordinator SignIn { get; init; }
    public required UserAccountClient Account { get; init; }
    public required LocalLock Lock { get; init; }
    public required IBiometricAuthenticator Biometric { get; init; }
    public required IPasskeyBridge Passkeys { get; init; }
    public required BankCoordinator Banks { get; init; }

    public WorkspaceGate Gate { get; set; } = WorkspaceGate.Preparing;
    public string? Purpose { get; set; }
    public EnrollmentSnapshot? Attempt { get; set; }
    public SessionChallenge? Challenge { get; set; }
    public AccessGrant? Grant { get; set; }
    public AccountSnapshot? Profile { get; set; }
    public FactorSetup? Setup { get; set; }
    public BackupSet? Backup { get; set; }
    public bool BackupAcknowledged { get; set; }
    public string? GrantAction { get; set; }
    public GrantBook Grants { get; } = new();
    public Guid? ContactChallenge { get; set; }
    public string Status { get; set; } = "Подключаем устройство…";
    public string? Error { get; set; }
    public bool Wide { get; set; }
    public string SettingsSection { get; set; } = "profile";
    public CancellationToken CeremonyToken => ceremony.Token;
    private CancellationTokenSource ceremony = new();

    public event Action? Changed;

    public void Notify() => Changed?.Invoke();

    public void Fail(Exception error)
    {
        Error = error is AccountFault fault ? fault.Message :
            error is ArgumentException ? "Проверь введённые данные и повтори." :
            "Не удалось выполнить действие. Повтори позже.";
        Notify();
    }

    public void ClearSecrets()
    {
        ceremony.Cancel();
        ceremony.Dispose();
        ceremony = new();
        Backup = null;
        BackupAcknowledged = false;
        Setup = null;
        Challenge = null;
        Grant = null;
        GrantAction = null;
        Grants.Clear();
        ContactChallenge = null;
        Error = null;
    }
}
