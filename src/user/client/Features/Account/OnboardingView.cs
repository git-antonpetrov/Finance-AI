using FinanceAI.Core.Account;

namespace FinanceAI.Features.Account;

/// <summary>Показывает самостоятельную регистрацию, добавление устройства и восстановление.</summary>
internal sealed class OnboardingView : ScrollView
{
    private readonly AccountWorkspace workspace;
    private readonly VerticalStackLayout stack = AccountChrome.Column();
    private readonly Entry login = AccountChrome.Field("Логин");
    private readonly Picker channel = new() { Title = "Канал подтверждения", MinimumHeightRequest = 52 };
    private readonly Entry contact = AccountChrome.Field("Почта или телефон");
    private readonly Entry code = AccountChrome.Field("Код подтверждения");
    private readonly Entry password = AccountChrome.Field("Пароль", true);
    private readonly Entry totp = AccountChrome.Field("Код приложения");
    private readonly Entry backup = AccountChrome.Field("Резервный код");
    private readonly Switch consent = new();
    private readonly Label status = AccountChrome.Text("", 16, "Muted");
    private readonly Label error = AccountChrome.Text("", 16, "Ink");
    private readonly Label secret = AccountChrome.Text("", 16, "Ink");

    public OnboardingView(AccountWorkspace workspace)
    {
        this.workspace = workspace;
        channel.Items.Add("email");
        channel.Items.Add("sms");
        channel.SelectedIndex = 0;
        Content = stack;
        workspace.Lock.RegisterClear(ClearSecrets);
        Render();
    }

    public void Render()
    {
        stack.Clear();
        string purpose = workspace.Purpose ?? "register";
        stack.Add(AccountChrome.Title(purpose switch
        {
            "add" => "Добавить устройство",
            "recover" => "Восстановить доступ",
            _ => "Создать аккаунт"
        }));
        stack.Add(AccountChrome.Text(purpose switch
        {
            "add" => "Подтверди логин и пароль. Если включена двухфакторная защита, подготовь второй фактор.",
            "recover" => "Понадобится подтверждённая почта или телефон. Если включена двухфакторная защита, подготовь второй фактор или резервный код.",
            _ => "Для регистрации понадобятся почта или телефон, новый пароль и согласие на обработку данных."
        }, 16, "Muted"));

        var attempt = workspace.Attempt;
        string phase = attempt?.Phase ?? "new";
        if (phase is "new" or "missing")
        {
            stack.Add(login);
            if (purpose is not "add")
            {
                stack.Add(channel);
                stack.Add(contact);
            }
            var start = AccountChrome.Action("Продолжить", true);
            start.Clicked += async (_, _) => await Run(() => workspace.Onboarding.StartAsync(
                purpose, login.Text ?? "", channel.SelectedItem?.ToString(), contact.Text, default));
            stack.Add(start);
        }
        else if (phase == "contact")
        {
            string mask = AccountRules.MaskContact(channel.SelectedItem?.ToString() ?? "email", contact.Text ?? "");
            stack.Add(AccountChrome.Text($"Если канал доступен, код отправлен на {mask}.", 16, "Muted"));
            stack.Add(code);
            AddVerify("Подтвердить код", () => workspace.Onboarding.VerifyContactAsync(code.Text ?? "", default));
            AddRecover();
        }
        else if (phase == "password")
        {
            stack.Add(password);
            AddVerify("Подтвердить пароль", () => workspace.Onboarding.VerifyPasswordAsync(password.Text ?? "", default));
        }
        else if (phase == "factor")
        {
            stack.Add(AccountChrome.Text("Подтверди второй фактор.", 16, "Muted"));
            stack.Add(totp);
            AddVerify("Подтвердить код приложения", () => workspace.Onboarding.VerifyTotpAsync(totp.Text ?? "", default));
            if (purpose == "recover")
            {
                stack.Add(backup);
                AddVerify("Использовать резервный код",
                    () => workspace.Onboarding.VerifyBackupAsync(backup.Text ?? "", default));
            }
            var passkey = AccountChrome.Action("Подтвердить ключом доступа");
            passkey.Clicked += async (_, _) => await PasskeyAsync();
            stack.Add(passkey);
        }
        else if (phase == "replacement")
        {
            stack.Add(AccountChrome.Text("Задай новый фактор защиты. Прежние коды больше не подойдут.", 16, "Muted"));
            var totpSetup = AccountChrome.Action("Подключить приложение", true);
            totpSetup.Clicked += async (_, _) => await Run(() => workspace.Onboarding.SetupFactorAsync("totp", default));
            var passkeySetup = AccountChrome.Action("Подключить ключ доступа");
            passkeySetup.Clicked += async (_, _) => await Run(() => workspace.Onboarding.SetupFactorAsync("passkey", default));
            stack.Add(totpSetup);
            stack.Add(passkeySetup);
        }
        else if (phase is "setup" or "backup_pending")
        {
            RenderSetup(attempt!);
        }
        else if (phase == "ready")
        {
            RenderReady(purpose);
        }
        else if (phase is "issuing" or "uncertain")
        {
            stack.Add(AccountChrome.Text("Выпуск сертификата ещё не завершён. Проверь статус перед повтором.", 16, "Muted"));
            var statusButton = AccountChrome.Action("Проверить статус", true);
            statusButton.Clicked += async (_, _) => await Run(() => workspace.Onboarding.RecoverAsync("status", default));
            stack.Add(statusButton);
        }
        else if (phase == "bound")
        {
            stack.Add(AccountChrome.Text("Устройство подключено. Войди, чтобы продолжить.", 16, "Ink"));
            var signIn = AccountChrome.Action("Войти", true);
            signIn.Clicked += (_, _) =>
            {
                workspace.Gate = WorkspaceGate.SignIn;
                workspace.Notify();
            };
            stack.Add(signIn);
        }

        status.Text = workspace.Status;
        error.Text = workspace.Error ?? "";
        error.IsVisible = !string.IsNullOrEmpty(workspace.Error);
        stack.Add(status);
        stack.Add(error);
        var cancel = AccountChrome.Action("Отменить попытку");
        cancel.Clicked += async (_, _) => await Run(() => workspace.Onboarding.CancelAsync(default));
        cancel.IsVisible = phase is not ("new" or "missing" or "bound");
        stack.Add(cancel);
    }

    private void RenderSetup(EnrollmentSnapshot attempt)
    {
        if (attempt.Phase == "setup")
        {
            if (attempt.Data.ValueKind == System.Text.Json.JsonValueKind.Object &&
                attempt.Data.TryGetProperty("uri", out var uri) && uri.GetString() is { } value)
            {
                secret.Text = value;
                stack.Add(AccountChrome.Text("Добавь ключ в приложение и введи текущий код. Секрет больше не покажем.", 16, "Muted"));
                stack.Add(secret);
            }
            else
                stack.Add(AccountChrome.Text("Подтверди ключ доступа на этом устройстве.", 16, "Muted"));
            stack.Add(totp);
            Guid setupId = attempt.Data.GetProperty("setup_id").GetGuid();
            string method = attempt.Data.TryGetProperty("method", out var named) ? named.GetString() ?? "totp" : "totp";
            if (method == "passkey")
            {
                var activate = AccountChrome.Action("Подтвердить ключ доступа", true);
                activate.Clicked += async (_, _) => await ActivatePasskeyAsync(setupId, attempt);
                stack.Add(activate);
            }
            else
                AddVerify("Подтвердить приложение",
                    () => workspace.Onboarding.ActivateTotpAsync(setupId, totp.Text ?? "", default));
        }
        else
        {
            stack.Add(AccountChrome.Text("Сохрани резервные коды отдельно. Они показываются один раз и никуда не копируются автоматически.", 16, "Muted"));
            if (workspace.Backup != null && !workspace.BackupAcknowledged)
            {
                foreach (var item in workspace.Backup.Codes)
                    stack.Add(AccountChrome.Text($"{item.Number}. {item.Code}", 16, "Ink"));
                var saved = AccountChrome.Action("Я сохранил коды — перейти к проверке", true);
                saved.Clicked += (_, _) =>
                {
                    workspace.BackupAcknowledged = true;
                    Render();
                };
                stack.Add(saved);
            }
            else if (workspace.Backup != null)
            {
                stack.Add(AccountChrome.Text($"Введи код номер {workspace.Backup.VerifyNumber}.", 16, "Muted"));
                stack.Add(code);
                var confirm = AccountChrome.Action("Подтвердить сохранение", true);
                confirm.Clicked += async (_, _) => await Run(() => workspace.Onboarding.ConfirmBackupAsync(
                    workspace.Backup.SetId, workspace.Backup.VerifyNumber, code.Text ?? "", default));
                stack.Add(confirm);
            }
            else
                stack.Add(AccountChrome.Text("Список кодов недоступен. Перезапусти подготовку фактора.", 16, "Ink"));
            var restart = AccountChrome.Action("Подготовить фактор заново");
            restart.Clicked += async (_, _) => await Run(() => workspace.Onboarding.RestartSetupAsync(default));
            stack.Add(restart);
        }
    }

    private void RenderReady(string purpose)
    {
        if (purpose == "register")
        {
            stack.Add(password);
            var agree = new HorizontalStackLayout { Spacing = 12, Children =
            {
                consent, AccountChrome.Text("Согласен на обработку данных", 16, "Ink")
            } };
            stack.Add(agree);
            var complete = AccountChrome.Action("Завершить регистрацию", true);
            complete.Clicked += async (_, _) => await Run(() => workspace.Onboarding.CompleteAsync(
                "first", password.Text, consent.IsToggled, workspace.Attempt?.ConsentVersion, null, default));
            stack.Add(complete);
        }
        else if (purpose == "recover")
        {
            stack.Add(password);
            var complete = AccountChrome.Action("Задать новый пароль и подключить устройство", true);
            complete.Clicked += async (_, _) => await Run(() => workspace.Onboarding.CompleteAsync(
                "recover", password.Text, false, null, null, default));
            stack.Add(complete);
        }
        else
        {
            var add = AccountChrome.Action("Добавить это устройство", true);
            add.Clicked += async (_, _) => await Run(() => workspace.Onboarding.CompleteAsync(
                "add", null, false, null, null, default));
            stack.Add(add);
            if (workspace.Attempt?.Data.ValueKind == System.Text.Json.JsonValueKind.Object &&
                workspace.Attempt.Data.TryGetProperty("devices", out var devices))
            {
                foreach (var device in devices.EnumerateArray())
                {
                    Guid id = device.GetProperty("device_id").GetGuid();
                    var replace = AccountChrome.Action("Заменить устройство " + id.ToString()[..8]);
                    replace.Clicked += async (_, _) => await Run(() => workspace.Onboarding.CompleteAsync(
                        "replace", null, false, null, id, default));
                    stack.Add(replace);
                }
            }
        }
    }

    private void AddVerify(string title, Func<Task<EnrollmentSnapshot>> action)
    {
        var button = AccountChrome.Action(title, true);
        button.Clicked += async (_, _) => await Run(action);
        stack.Add(button);
    }

    private void AddRecover()
    {
        var resend = AccountChrome.Action("Отправить код ещё раз");
        resend.Clicked += async (_, _) => await Run(() => workspace.Onboarding.ResendAsync(default));
        stack.Add(resend);
    }

    private async Task PasskeyAsync()
    {
        try
        {
            if (workspace.Attempt?.Data.ValueKind != System.Text.Json.JsonValueKind.Object ||
                !workspace.Attempt.Data.TryGetProperty("options", out var options))
                throw new InvalidOperationException();
            var credential = await workspace.Passkeys.GetAsync(options, workspace.CeremonyToken);
            await Run(() => workspace.Onboarding.VerifyPasskeyAsync(credential, default));
        }
        catch (Exception ex) { workspace.Fail(ex); Render(); }
    }

    private async Task ActivatePasskeyAsync(Guid setupId, EnrollmentSnapshot attempt)
    {
        try
        {
            var options = attempt.Data.GetProperty("options");
            var credential = await workspace.Passkeys.CreateAsync(options, workspace.CeremonyToken);
            await Run(() => workspace.Onboarding.ActivatePasskeyAsync(setupId, credential, default));
        }
        catch (Exception ex) { workspace.Fail(ex); Render(); }
    }

    private async Task Run(Func<Task<EnrollmentSnapshot>> action)
    {
        workspace.Error = null;
        workspace.Status = "Проверяем данные…";
        Render();
        try
        {
            workspace.Attempt = await action();
            workspace.BackupAcknowledged = false;
            if (workspace.Attempt.Phase == "backup_pending" &&
                workspace.Attempt.Data.ValueKind == System.Text.Json.JsonValueKind.Object &&
                workspace.Attempt.Data.TryGetProperty("codes", out _))
                workspace.Backup = AccountParser.Backup(workspace.Attempt.Data);
            if (workspace.Attempt.Phase is "ready" or "bound")
                workspace.Backup = null;
            workspace.Status = workspace.Attempt.Phase == "bound"
                ? "Устройство подключено. Для продолжения нужен вход."
                : "Продолжи подтверждение.";
            if (workspace.Attempt.Phase == "cancelled")
            {
                bool replace = workspace.Purpose is "recover" or "add" || workspace.Gate == WorkspaceGate.Recovery;
                workspace.Attempt = await workspace.Onboarding.PrepareAsync(default, replace) is { } state
                    ? new EnrollmentSnapshot(state.Alias, state.Phase, workspace.Purpose, null, null, null, default, state.DeviceId)
                    : workspace.Attempt;
                workspace.Status = "Попытка отменена.";
            }
        }
        catch (Exception ex) { workspace.Fail(ex); }
        Render();
        workspace.Notify();
    }

    private void ClearSecrets()
    {
        password.Text = "";
        code.Text = "";
        totp.Text = "";
        backup.Text = "";
        secret.Text = "";
        workspace.Backup = null;
        workspace.BackupAcknowledged = false;
    }
}
