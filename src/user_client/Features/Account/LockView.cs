using FinanceAI.Core.Account;

namespace FinanceAI.Features.Account;

/// <summary>Закрывает содержимое до локальной разблокировки или повторного входа.</summary>
internal sealed class LockView : Grid
{
    private readonly AccountWorkspace workspace;
    private readonly Label status = AccountChrome.Text("Приложение заблокировано.", 16, "Ink");

    public LockView(AccountWorkspace workspace)
    {
        this.workspace = workspace;
        AccountChrome.Theme(this, BackgroundColorProperty, "Surface");
        var unlock = AccountChrome.Action("Разблокировать", true);
        unlock.Clicked += async (_, _) => await UnlockAsync();
        var password = AccountChrome.Action("Войти с паролем");
        password.Clicked += async (_, _) =>
        {
            await workspace.Lock.FallbackToPasswordAsync(workspace.Session);
            workspace.ClearSecrets();
            workspace.Gate = GateFlow.AfterPasswordFallback() == UnlockDestination.SignIn
                ? WorkspaceGate.SignIn : WorkspaceGate.Locked;
            workspace.Notify();
        };
        Children.Add(new VerticalStackLayout
        {
            Padding = 24,
            Spacing = 16,
            VerticalOptions = LayoutOptions.Center,
            MaximumWidthRequest = 440,
            Children =
            {
                AccountChrome.Title("Finance AI"),
                status,
                unlock,
                password
            }
        });
    }

    private async Task UnlockAsync()
    {
        status.Text = "Проверяем разблокировку…";
        try
        {
            bool unlocked = await workspace.Lock.UnlockAsync(workspace.Session, workspace.Enrollment, default);
            if (GateFlow.AfterBiometric(unlocked) == UnlockDestination.Ready)
            {
                workspace.Gate = WorkspaceGate.Ready;
                workspace.Notify();
                return;
            }
            status.Text = "Разблокировка не выполнена. Повтори или войди с паролем.";
        }
        catch (Exception)
        {
            status.Text = "Сертификат устройства недоступен. Войди заново или восстанови доступ.";
            workspace.Purpose = "recover";
            await workspace.Onboarding.PrepareAsync(default, true);
            workspace.Attempt = await workspace.Onboarding.ResumeAsync(default);
            workspace.Gate = WorkspaceGate.Recovery;
            workspace.Notify();
        }
    }
}
