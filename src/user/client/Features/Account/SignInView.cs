using FinanceAI.Core.Account;

namespace FinanceAI.Features.Account;

/// <summary>Показывает вход, второй фактор и переход к восстановлению при отзыве сертификата.</summary>
internal sealed class SignInView : ScrollView
{
    private readonly AccountWorkspace workspace;
    private readonly VerticalStackLayout stack = AccountChrome.Column();
    private readonly Entry login = AccountChrome.Field("Логин");
    private readonly Entry password = AccountChrome.Field("Пароль", true);
    private readonly Entry totp = AccountChrome.Field("Код приложения");
    private readonly Label error = AccountChrome.Text("", 16, "Ink");

    public SignInView(AccountWorkspace workspace)
    {
        this.workspace = workspace;
        Content = stack;
        workspace.Lock.RegisterClear(ClearSecrets);
        Render();
    }

    public void Render()
    {
        stack.Clear();
        stack.Add(AccountChrome.Title("Войти"));
        if (workspace.SignIn.CertificateRejected)
        {
            stack.Add(AccountChrome.Text("Сертификат устройства больше не действует. Восстанови доступ или подключи устройство заново.", 16, "Muted"));
            var recover = AccountChrome.Action("Восстановить доступ", true);
            recover.Clicked += async (_, _) =>
            {
                await EnterRecoveryAsync();
                workspace.Notify();
            };
            stack.Add(recover);
        }
        else if (workspace.Challenge == null)
        {
            stack.Add(AccountChrome.Text("Для входа понадобятся логин и пароль. Если включена двухфакторная защита, подготовь второй фактор.", 16, "Muted"));
            stack.Add(login);
            stack.Add(password);
            var submit = AccountChrome.Action("Войти", true);
            submit.Clicked += async (_, _) => await StartAsync();
            stack.Add(submit);
        }
        else
        {
            stack.Add(AccountChrome.Text("Подтверди второй фактор.", 16, "Muted"));
            if (workspace.Challenge.Methods.Contains("totp"))
            {
                stack.Add(totp);
                var verify = AccountChrome.Action("Подтвердить код", true);
                verify.Clicked += async (_, _) => await VerifyTotpAsync();
                stack.Add(verify);
            }
            if (workspace.Challenge.Methods.Contains("passkey") && workspace.Challenge.Options is { } options)
            {
                var passkey = AccountChrome.Action("Подтвердить ключом доступа");
                passkey.Clicked += async (_, _) => await VerifyPasskeyAsync(options);
                stack.Add(passkey);
            }
        }

        error.Text = workspace.Error ?? "";
        error.IsVisible = !string.IsNullOrEmpty(workspace.Error);
        stack.Add(error);

        foreach (var (label, purpose) in new[] { ("Создать аккаунт", "register"), ("Добавить устройство", "add"),
            ("Восстановить доступ", "recover") })
        {
            var button = AccountChrome.Action(label);
            button.Clicked += async (_, _) =>
            {
                workspace.Purpose = purpose;
                if (purpose is "recover" or "add")
                {
                    await workspace.Onboarding.PrepareAsync(default, true);
                    workspace.Attempt = await workspace.Onboarding.ResumeAsync(default);
                }
                workspace.Gate = purpose == "recover" ? WorkspaceGate.Recovery : WorkspaceGate.Onboarding;
                workspace.Notify();
            };
            stack.Add(button);
        }
    }

    private async Task StartAsync()
    {
        workspace.Error = null;
        try
        {
            var result = await workspace.SignIn.StartAsync(login.Text ?? "", password.Text ?? "", default);
            password.Text = "";
            if (!result.Completed)
                workspace.Challenge = result.Challenge;
            else
            {
                workspace.Challenge = null;
                workspace.Profile = await workspace.Account.GetAsync(default);
                workspace.Gate = WorkspaceGate.BankPrompt;
            }
        }
        catch (Exception ex)
        {
            password.Text = "";
            workspace.Fail(ex);
            if (workspace.SignIn.CertificateRejected)
                await EnterRecoveryAsync();
        }
        Render();
        workspace.Notify();
    }

    private async Task VerifyTotpAsync()
    {
        try
        {
            await workspace.SignIn.VerifyTotpAsync(workspace.Challenge!.ChallengeId, totp.Text ?? "", default);
            totp.Text = "";
            workspace.Challenge = null;
            workspace.Profile = await workspace.Account.GetAsync(default);
            workspace.Gate = WorkspaceGate.BankPrompt;
        }
        catch (Exception ex) { workspace.Fail(ex); }
        Render();
        workspace.Notify();
    }

    private async Task VerifyPasskeyAsync(System.Text.Json.JsonElement options)
    {
        try
        {
            await workspace.SignIn.VerifyPasskeyAsync(workspace.Challenge!.ChallengeId, options, workspace.CeremonyToken);
            workspace.Challenge = null;
            workspace.Profile = await workspace.Account.GetAsync(default);
            workspace.Gate = WorkspaceGate.BankPrompt;
        }
        catch (Exception ex) { workspace.Fail(ex); }
        Render();
        workspace.Notify();
    }

    private async Task EnterRecoveryAsync()
    {
        workspace.Purpose = "recover";
        await workspace.Onboarding.PrepareAsync(default, true);
        workspace.Attempt = await workspace.Onboarding.ResumeAsync(default);
        workspace.Gate = WorkspaceGate.Recovery;
    }

    private void ClearSecrets()
    {
        password.Text = "";
        totp.Text = "";
    }
}
