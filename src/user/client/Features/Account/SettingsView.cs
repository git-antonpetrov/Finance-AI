using FinanceAI.Core.Account;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace FinanceAI.Features.Account;

/// <summary>Показывает настройки аккаунта: на телефоне списком, на широком экране в двух колонках.</summary>
internal sealed class SettingsView : Grid
{
    private static readonly (string Id, string Title)[] Sections =
    [
        ("profile", "Профиль"),
        ("banks", "Банки и инвестиции"),
        ("password", "Пароль"),
        ("contacts", "Контакты"),
        ("totp", "Приложение"),
        ("passkeys", "Ключи доступа"),
        ("backup", "Резервные коды"),
        ("devices", "Устройства"),
        ("lock", "Блокировка"),
        ("theme", "Оформление")
    ];

    private readonly AccountWorkspace workspace;
    private readonly VerticalStackLayout menu = new() { Spacing = 8, Padding = 12 };
    private readonly VerticalStackLayout detail = AccountChrome.Column();
    private readonly ScrollView menuScroll;
    private readonly ScrollView detailScroll;
    private readonly Entry password = AccountChrome.Field("Текущий пароль", true);
    private readonly Entry nextPassword = AccountChrome.Field("Новый пароль", true);
    private readonly Entry contact = AccountChrome.Field("Новая почта или телефон");
    private readonly Picker channel = new() { Title = "Канал", MinimumHeightRequest = 52 };
    private readonly Entry code = AccountChrome.Field("Код подтверждения");
    private readonly BankView banks;
    private readonly Label error = AccountChrome.Text("", 16, "Ink");

    public SettingsView(AccountWorkspace workspace)
    {
        this.workspace = workspace;
        banks = new BankView(workspace, settingsMode: true);
        channel.Items.Add("email");
        channel.Items.Add("sms");
        channel.SelectedIndex = 0;
        menuScroll = new ScrollView { Content = menu };
        detailScroll = new ScrollView { Content = detail };
        workspace.Lock.RegisterClear(ClearSecrets);
        SizeChanged += (_, _) => Arrange();
        Arrange();
        Render();
    }

    public void Render()
    {
        if (workspace.SettingsSection != "banks") banks.ClearSensitive();
        menu.Clear();
        menu.Add(AccountChrome.Title("Настройки"));
        foreach (var (id, title) in Sections)
        {
            var button = AccountChrome.Action(title, workspace.SettingsSection == id);
            button.MinimumWidthRequest = 48;
            button.Clicked += (_, _) =>
            {
                workspace.SettingsSection = id;
                Render();
            };
            menu.Add(button);
        }

        detail.Clear();
        detail.Add(AccountChrome.Title(Sections.First(item => item.Id == workspace.SettingsSection).Title));
        error.Text = workspace.Error ?? "";
        switch (workspace.SettingsSection)
        {
            case "password": RenderPassword(); break;
            case "contacts": RenderContacts(); break;
            case "totp": RenderFactor("totp"); break;
            case "passkeys": RenderFactor("passkey"); break;
            case "backup": RenderBackup(); break;
            case "devices": RenderDevices(); break;
            case "banks": RenderBanks(); break;
            case "lock": RenderLock(); break;
            case "theme": RenderTheme(); break;
            default: RenderProfile(); break;
        }
        if (!string.IsNullOrEmpty(workspace.Error))
            detail.Add(error);
        Arrange();
    }

    private void Arrange()
    {
        bool wide = Width >= 900 && DeviceInfo.Idiom != DeviceIdiom.Phone;
        workspace.Wide = wide;
        Children.Clear();
        ColumnDefinitions.Clear();
        if (wide)
        {
            ColumnDefinitions.Add(new(280));
            ColumnDefinitions.Add(new(GridLength.Star));
            Grid.SetColumn(menuScroll, 0);
            Grid.SetColumn(detailScroll, 1);
            Children.Add(menuScroll);
            Children.Add(detailScroll);
        }
        else if (workspace.SettingsSection == "profile" && !detail.Children.OfType<Button>().Any(b => b.Text == "К разделам"))
        {
            Children.Add(menuScroll);
        }
        else
        {
            var back = AccountChrome.Action("К разделам");
            back.MinimumWidthRequest = 48;
            back.Clicked += (_, _) =>
            {
                if (HandleBankBack()) return;
                workspace.SettingsSection = "profile";
                Render();
            };
            if (detail.Children.FirstOrDefault() is not Button)
                detail.Insert(0, back);
            Children.Add(detailScroll);
        }
    }

    private void RenderProfile()
    {
        var profile = workspace.Profile;
        if (profile == null)
        {
            detail.Add(AccountChrome.Text("Войди, чтобы увидеть логин, контакты, факторы и устройства.", 16, "Muted"));
            var load = AccountChrome.Action("Обновить профиль", true);
            load.Clicked += async (_, _) => await LoadAsync();
            detail.Add(load);
            return;
        }
        detail.Add(AccountChrome.Text("Логин: " + (profile.Login ?? "недоступен"), 16, "Ink"));
        foreach (var item in profile.Contacts)
            detail.Add(AccountChrome.Text($"{item.Channel}: {item.Value}{(item.Verified ? "" : " (не подтверждён)")}", 16, "Muted"));
        detail.Add(AccountChrome.Text($"Факторы: {profile.Factors.Length}. Резервных кодов: {profile.BackupRemaining}.", 16, "Muted"));
        detail.Add(AccountChrome.Text($"Устройства: {profile.Devices.Length}.", 16, "Muted"));
        var refresh = AccountChrome.Action("Обновить профиль");
        refresh.Clicked += async (_, _) => await LoadAsync();
        detail.Add(refresh);
        var logout = AccountChrome.Action("Выйти");
        logout.Clicked += async (_, _) =>
        {
            await workspace.Session.LockAsync(true);
            workspace.ClearSecrets();
            banks.ClearSensitive();
            workspace.Profile = null;
            workspace.Gate = WorkspaceGate.SignIn;
            workspace.Notify();
        };
        detail.Add(logout);
    }

    private void RenderPassword()
    {
        detail.Add(password);
        var reauth = AccountChrome.Action("Подтвердить пароль", true);
        reauth.Clicked += async (_, _) => await ReauthAsync("/account/password");
        detail.Add(reauth);
        if (workspace.Grants.Matches("/account/password"))
        {
            detail.Add(nextPassword);
            var change = AccountChrome.Action("Сменить пароль", true);
            change.Clicked += async (_, _) =>
            {
                try
                {
                    var grant = ConsumeGrant("/account/password");
                    await workspace.Account.ChangePasswordAsync(grant.GrantId, nextPassword.Text ?? "", default);
                    ClearSecrets();
                    workspace.Profile = null;
                    workspace.Gate = WorkspaceGate.SignIn;
                    workspace.Status = "Пароль изменён. Войди снова.";
                }
                catch (Exception ex) { workspace.Fail(ex); }
                workspace.Notify();
            };
            detail.Add(change);
        }
        RenderChallenge();
    }

    private void RenderContacts()
    {
        detail.Add(channel);
        detail.Add(contact);
        var start = AccountChrome.Action("Отправить код", true);
        start.Clicked += async (_, _) =>
        {
            try
            {
                await EnsureGrantAsync("/account/contact/start");
                if (workspace.Grant == null)
                    return;
                var grant = ConsumeGrant("/account/contact/start");
                var challenge = await workspace.Account.StartContactAsync(grant.GrantId,
                    channel.SelectedItem?.ToString() ?? "email", contact.Text ?? "", default);
                workspace.ContactChallenge = challenge.ChallengeId;
                workspace.Error = null;
            }
            catch (Exception ex) { workspace.Fail(ex); }
            Render();
        };
        detail.Add(password);
        detail.Add(start);
        if (workspace.ContactChallenge != null)
        {
            string mask = AccountRules.MaskContact(channel.SelectedItem?.ToString() ?? "email", contact.Text ?? "");
            detail.Add(AccountChrome.Text($"Если канал доступен, код отправлен на {mask}.", 16, "Muted"));
            detail.Add(code);
            var verify = AccountChrome.Action("Подтвердить контакт", true);
            verify.Clicked += async (_, _) =>
            {
                try
                {
                    await workspace.Account.VerifyContactAsync(workspace.ContactChallenge.Value, code.Text ?? "", default);
                    workspace.ContactChallenge = null;
                    await LoadAsync();
                }
                catch (Exception ex) { workspace.Fail(ex); Render(); }
            };
            detail.Add(verify);
        }
        RenderChallenge();
    }

    private void RenderFactor(string method)
    {
        foreach (var factor in workspace.Profile?.Factors.Where(item => item.Method == method) ?? [])
        {
            var remove = AccountChrome.Action("Удалить фактор");
            remove.Clicked += async (_, _) =>
            {
                try
                {
                    await EnsureGrantAsync("/account/factors/remove");
                    if (workspace.Grant == null)
                        return;
                    var grant = ConsumeGrant("/account/factors/remove");
                    await workspace.Account.RemoveFactorAsync(grant.GrantId, factor.FactorId, default);
                    await LoadAsync();
                }
                catch (Exception ex) { workspace.Fail(ex); Render(); }
            };
            detail.Add(AccountChrome.Panel(new VerticalStackLayout
            {
                Spacing = 8,
                Children = { AccountChrome.Text(factor.Method + " · " + factor.CreatedAt.UtcDateTime.ToString("u"), 16, "Ink"), remove }
            }));
        }
        detail.Add(password);
        var start = AccountChrome.Action(method == "totp" ? "Подключить приложение" : "Подключить ключ доступа", true);
        start.Clicked += async (_, _) => await StartFactorAsync(method);
        detail.Add(start);
        if (workspace.Setup != null)
        {
            if (workspace.Setup.Uri != null)
                detail.Add(AccountChrome.Text(workspace.Setup.Uri, 16, "Ink"));
            detail.Add(code);
            var verify = AccountChrome.Action("Подтвердить фактор", true);
            verify.Clicked += async (_, _) => await VerifyFactorAsync();
            detail.Add(verify);
        }
        if (workspace.Backup != null)
            RenderBackupCodes();
        RenderChallenge();
    }

    private void RenderBackup()
    {
        detail.Add(AccountChrome.Text($"Осталось кодов: {workspace.Profile?.BackupRemaining ?? 0}. Новые коды показываются один раз.", 16, "Muted"));
        detail.Add(password);
        var rotate = AccountChrome.Action("Выпустить новые коды", true);
        rotate.Clicked += async (_, _) =>
        {
            try
            {
                await EnsureGrantAsync("/account/backup/rotate");
                if (workspace.Grant == null)
                    return;
                var grant = ConsumeGrant("/account/backup/rotate");
                workspace.Backup = await workspace.Account.RotateBackupAsync(grant.GrantId, default);
                workspace.BackupAcknowledged = false;
            }
            catch (Exception ex) { workspace.Fail(ex); }
            Render();
        };
        detail.Add(rotate);
        if (workspace.Backup != null)
            RenderBackupCodes();
        RenderChallenge();
    }

    private void RenderBackupCodes()
    {
        detail.Add(AccountChrome.Text("Сохрани коды отдельно. Автоматическое копирование отключено.", 16, "Muted"));
        if (!workspace.BackupAcknowledged)
        {
            foreach (var item in workspace.Backup!.Codes)
                detail.Add(AccountChrome.Text($"{item.Number}. {item.Code}", 16, "Ink"));
            var saved = AccountChrome.Action("Я сохранил коды — перейти к проверке", true);
            saved.Clicked += (_, _) =>
            {
                workspace.BackupAcknowledged = true;
                Render();
            };
            detail.Add(saved);
            return;
        }
        detail.Add(AccountChrome.Text($"Введи код номер {workspace.Backup!.VerifyNumber}.", 16, "Muted"));
        detail.Add(code);
        var confirm = AccountChrome.Action("Подтвердить сохранение", true);
        confirm.Clicked += async (_, _) =>
        {
            try
            {
                await workspace.Account.ConfirmBackupAsync(workspace.Backup.SetId, workspace.Backup.VerifyNumber,
                    code.Text ?? "", default);
                workspace.Backup = null;
                workspace.BackupAcknowledged = false;
                await LoadAsync();
            }
            catch (Exception ex) { workspace.Fail(ex); Render(); }
        };
        var cancel = AccountChrome.Action("Отменить выпуск");
        cancel.Clicked += async (_, _) =>
        {
            try
            {
                await workspace.Account.CancelPendingAsync(workspace.Backup!.SetId, default);
                workspace.Backup = null;
            }
            catch (Exception ex) { workspace.Fail(ex); }
            Render();
        };
        detail.Add(confirm);
        detail.Add(cancel);
    }

    private void RenderDevices()
    {
        foreach (var device in workspace.Profile?.Devices ?? [])
        {
            var row = new VerticalStackLayout { Spacing = 8 };
            row.Add(AccountChrome.Text((device.Current ? "Это устройство" : "Другое устройство") +
                " · до " + device.NotAfter.UtcDateTime.ToString("u"), 16, "Ink"));
            if (device.Current)
            {
                var renew = AccountChrome.Action("Продлить сертификат");
                renew.Clicked += async (_, _) =>
                {
                    try { await workspace.Account.RenewAsync(default); await LoadAsync(); }
                    catch (Exception ex) { workspace.Fail(ex); Render(); }
                };
                row.Add(renew);
            }
            var revoke = AccountChrome.Action("Отозвать устройство");
            revoke.Clicked += async (_, _) =>
            {
                try
                {
                    await EnsureGrantAsync("/devices/revoke");
                    if (workspace.Grant == null)
                        return;
                    var grant = ConsumeGrant("/devices/revoke");
                    await workspace.Account.RevokeDeviceAsync(grant.GrantId, device.DeviceId, default);
                    if (device.Current)
                    {
                        await workspace.Session.LockAsync(true);
                        workspace.Purpose = "recover";
                        await workspace.Onboarding.PrepareAsync(default, true);
                        workspace.Attempt = await workspace.Onboarding.ResumeAsync(default);
                        workspace.Gate = WorkspaceGate.Recovery;
                    }
                    else
                        await LoadAsync();
                }
                catch (Exception ex) { workspace.Fail(ex); }
                workspace.Notify();
            };
            row.Add(revoke);
            detail.Add(AccountChrome.Panel(row));
        }
        detail.Add(password);
        RenderChallenge();
    }

    private void RenderLock()
    {
        var enable = AccountChrome.Action("Включить разблокировку устройства", true);
        enable.Clicked += async (_, _) =>
        {
            if (!await workspace.Biometric.IsAvailableAsync(default))
            {
                workspace.Error = "Разблокировка устройства недоступна. Останется вход с паролем.";
                Render();
                return;
            }
            await workspace.Lock.SetBiometricAsync(true);
            workspace.Error = null;
            Render();
        };
        var disable = AccountChrome.Action("Отключить локальную разблокировку");
        disable.Clicked += async (_, _) =>
        {
            await workspace.Lock.SetBiometricAsync(false);
            Render();
        };
        detail.Add(AccountChrome.Text("После возвращения из фона нужна разблокировка ОС или повторный вход. Биометрия не заменяет серверный фактор.", 16, "Muted"));
        detail.Add(enable);
        detail.Add(disable);
    }

    private void RenderTheme()
    {
        foreach (var (title, theme) in new[] { ("Как в системе", AppTheme.Unspecified),
            ("Светлое", AppTheme.Light), ("Тёмное", AppTheme.Dark) })
        {
            var option = new RadioButton
            {
                Content = title, GroupName = "Theme", MinimumHeightRequest = 52,
                IsChecked = Application.Current!.UserAppTheme == theme, FontSize = 16
            };
            AccountChrome.Theme(option, RadioButton.TextColorProperty, "Ink");
            option.CheckedChanged += (_, args) =>
            {
                if (!args.Value)
                    return;
                Preferences.Default.Set("theme", (int)theme);
                Application.Current!.UserAppTheme = theme;
            };
            detail.Add(option);
        }
    }

    /// <summary>Открывает список только в активном разделе настроек.</summary>
    private void RenderBanks()
    {
        detail.Add(banks);
        if (workspace.Gate == WorkspaceGate.Ready && IsVisible) banks.Open();
    }

    /// <summary>Закрывает подтверждение до перехода к меню настроек.</summary>
    public bool HandleBankBack() => workspace.SettingsSection == "banks" && banks.HandleBack();

    /// <summary>Сбрасывает временное состояние при смене вкладки.</summary>
    public void CloseBanks() => banks.ClearSensitive();

    /// <summary>Показывает доступные способы повторного подтверждения.</summary>
    private void RenderChallenge()
    {
        if (workspace.Challenge == null)
            return;
        detail.Add(AccountChrome.Text("Подтверди второй фактор.", 16, "Muted"));
        if (workspace.Challenge.Methods.Contains("totp"))
        {
            detail.Add(code);
            var verify = AccountChrome.Action("Подтвердить действие", true);
            verify.Clicked += async (_, _) =>
            {
                try
                {
                    workspace.Grant = await workspace.Account.VerifyReauthAsync(workspace.Challenge.ChallengeId,
                        new JsonObject { ["kind"] = "totp", ["code"] = code.Text }, workspace.GrantAction ?? "", default);
                    workspace.Grants.Issue(workspace.Grant);
                    workspace.Challenge = null;
                }
                catch (Exception ex) { workspace.Fail(ex); }
                Render();
            };
            detail.Add(verify);
        }
        if (workspace.Challenge.Methods.Contains("passkey") && workspace.Challenge.Options is { } options)
        {
            var passkey = AccountChrome.Action("Подтвердить ключом доступа");
            passkey.Clicked += async (_, _) => await VerifyPasskeyReauthAsync(options);
            detail.Add(passkey);
        }
    }

    private async Task VerifyPasskeyReauthAsync(JsonElement options)
    {
        try
        {
            var credential = await workspace.Account.AssertPasskeyAsync(options, workspace.CeremonyToken);
            workspace.Grant = await workspace.Account.VerifyReauthAsync(
                workspace.Challenge!.ChallengeId,
                new JsonObject { ["kind"] = "passkey", ["credential"] = JsonNode.Parse(credential.GetRawText()) },
                workspace.GrantAction ?? "", workspace.CeremonyToken);
            workspace.Grants.Issue(workspace.Grant);
            workspace.Challenge = null;
        }
        catch (Exception ex) { workspace.Fail(ex); }
        Render();
    }

    private async Task ReauthAsync(string action)
    {
        try
        {
            var (challenge, grant) = await workspace.Account.ReauthAsync(action, password.Text ?? "", default);
            password.Text = "";
            workspace.Challenge = challenge;
            workspace.GrantAction = action;
            workspace.Grant = grant;
            if (grant != null)
                workspace.Grants.Issue(grant);
            workspace.Error = null;
        }
        catch (Exception ex) { workspace.Fail(ex); }
        Render();
    }

    private async Task EnsureGrantAsync(string action)
    {
        if (workspace.Grants.Matches(action))
        {
            workspace.Grant = workspace.Grants.Current;
            return;
        }
        workspace.Grant = null;
        await ReauthAsync(action);
    }

    private AccessGrant ConsumeGrant(string action)
    {
        var grant = workspace.Grants.Consume(action);
        workspace.Grant = null;
        return grant;
    }

    private async Task StartFactorAsync(string method)
    {
        try
        {
            await EnsureGrantAsync("/account/factors/start");
            if (workspace.Grant == null)
                return;
            var grant = ConsumeGrant("/account/factors/start");
            workspace.Setup = await workspace.Account.StartFactorAsync(grant.GrantId, method, default);
            if (method == "passkey" && workspace.Setup.Options is { } options)
            {
                var credential = await workspace.Account.CreatePasskeyAsync(options, workspace.CeremonyToken);
                var result = await workspace.Account.VerifyFactorAsync(workspace.Setup.SetupId, null, credential, default);
                await AfterFactorAsync(result);
            }
        }
        catch (Exception ex) { workspace.Fail(ex); }
        Render();
    }

    private async Task VerifyFactorAsync()
    {
        try
        {
            var result = await workspace.Account.VerifyFactorAsync(workspace.Setup!.SetupId, code.Text, null, default);
            await AfterFactorAsync(result);
        }
        catch (Exception ex) { workspace.Fail(ex); Render(); }
    }

    private async Task AfterFactorAsync(System.Text.Json.JsonElement result)
    {
        workspace.Setup = null;
        code.Text = "";
        if (result.TryGetProperty("set_id", out _))
        {
            workspace.Backup = AccountParser.Backup(result);
            workspace.BackupAcknowledged = false;
        }
        else
            await LoadAsync();
        Render();
    }

    private async Task LoadAsync()
    {
        try
        {
            workspace.Profile = await workspace.Account.GetAsync(default);
            workspace.Error = null;
        }
        catch (Exception ex)
        {
            workspace.Fail(ex);
            if (ex is AccountFault { Status: 401 })
            {
                if (workspace.SignIn.CertificateRejected)
                {
                    workspace.Purpose = "recover";
                    await workspace.Onboarding.PrepareAsync(default, true);
                    workspace.Attempt = await workspace.Onboarding.ResumeAsync(default);
                    workspace.Gate = WorkspaceGate.Recovery;
                }
                else
                    workspace.Gate = WorkspaceGate.SignIn;
                workspace.Notify();
                return;
            }
        }
        Render();
    }

    private void ClearSecrets()
    {
        password.Text = "";
        nextPassword.Text = "";
        code.Text = "";
        workspace.Backup = null;
        workspace.BackupAcknowledged = false;
        workspace.Setup = null;
        workspace.Grant = null;
        workspace.Grants.Clear();
        banks.ClearSensitive();
    }
}
