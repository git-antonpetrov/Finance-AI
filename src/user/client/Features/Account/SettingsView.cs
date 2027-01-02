using FinanceAI.Core.Account;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace FinanceAI.Features.Account;

/// <summary>ÐŸÐ¾ÐºÐ°Ð·Ñ‹Ð²Ð°ÐµÑ‚ Ð½Ð°ÑÑ‚Ñ€Ð¾Ð¹ÐºÐ¸ Ð°ÐºÐºÐ°ÑƒÐ½Ñ‚Ð°: Ð½Ð° Ñ‚ÐµÐ»ÐµÑ„Ð¾Ð½Ðµ ÑÐ¿Ð¸ÑÐºÐ¾Ð¼, Ð½Ð° ÑˆÐ¸Ñ€Ð¾ÐºÐ¾Ð¼ ÑÐºÑ€Ð°Ð½Ðµ Ð² Ð´Ð²ÑƒÑ… ÐºÐ¾Ð»Ð¾Ð½ÐºÐ°Ñ….</summary>
internal sealed class SettingsView : Grid
{
    private static readonly (string Id, string Title)[] Sections =
    [
        ("profile", "ÐŸÑ€Ð¾Ñ„Ð¸Ð»ÑŒ"),
        ("banks", "Ð‘Ð°Ð½ÐºÐ¸"),
        ("password", "ÐŸÐ°Ñ€Ð¾Ð»ÑŒ"),
        ("contacts", "ÐšÐ¾Ð½Ñ‚Ð°ÐºÑ‚Ñ‹"),
        ("totp", "ÐŸÑ€Ð¸Ð»Ð¾Ð¶ÐµÐ½Ð¸Ðµ"),
        ("passkeys", "ÐšÐ»ÑŽÑ‡Ð¸ Ð´Ð¾ÑÑ‚ÑƒÐ¿Ð°"),
        ("backup", "Ð ÐµÐ·ÐµÑ€Ð²Ð½Ñ‹Ðµ ÐºÐ¾Ð´Ñ‹"),
        ("devices", "Ð£ÑÑ‚Ñ€Ð¾Ð¹ÑÑ‚Ð²Ð°"),
        ("lock", "Ð‘Ð»Ð¾ÐºÐ¸Ñ€Ð¾Ð²ÐºÐ°"),
        ("theme", "ÐžÑ„Ð¾Ñ€Ð¼Ð»ÐµÐ½Ð¸Ðµ")
    ];

    private readonly AccountWorkspace workspace;
    private readonly VerticalStackLayout menu = new() { Spacing = 8, Padding = 12 };
    private readonly VerticalStackLayout detail = AccountChrome.Column();
    private readonly ScrollView menuScroll;
    private readonly ScrollView detailScroll;
    private readonly Entry password = AccountChrome.Field("Ð¢ÐµÐºÑƒÑ‰Ð¸Ð¹ Ð¿Ð°Ñ€Ð¾Ð»ÑŒ", true);
    private readonly Entry nextPassword = AccountChrome.Field("ÐÐ¾Ð²Ñ‹Ð¹ Ð¿Ð°Ñ€Ð¾Ð»ÑŒ", true);
    private readonly Entry contact = AccountChrome.Field("ÐÐ¾Ð²Ð°Ñ Ð¿Ð¾Ñ‡Ñ‚Ð° Ð¸Ð»Ð¸ Ñ‚ÐµÐ»ÐµÑ„Ð¾Ð½");
    private readonly Picker channel = new() { Title = "ÐšÐ°Ð½Ð°Ð»", MinimumHeightRequest = 52 };
    private readonly Entry code = AccountChrome.Field("ÐšÐ¾Ð´ Ð¿Ð¾Ð´Ñ‚Ð²ÐµÑ€Ð¶Ð´ÐµÐ½Ð¸Ñ");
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
        menu.Add(AccountChrome.Title("ÐÐ°ÑÑ‚Ñ€Ð¾Ð¹ÐºÐ¸"));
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
        else if (workspace.SettingsSection == "profile" && !detail.Children.OfType<Button>().Any(b => b.Text == "Ðš Ñ€Ð°Ð·Ð´ÐµÐ»Ð°Ð¼"))
        {
            Children.Add(menuScroll);
        }
        else
        {
            var back = AccountChrome.Action("Ðš Ñ€Ð°Ð·Ð´ÐµÐ»Ð°Ð¼");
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
            detail.Add(AccountChrome.Text("Ð’Ð¾Ð¹Ð´Ð¸, Ñ‡Ñ‚Ð¾Ð±Ñ‹ ÑƒÐ²Ð¸Ð´ÐµÑ‚ÑŒ Ð»Ð¾Ð³Ð¸Ð½, ÐºÐ¾Ð½Ñ‚Ð°ÐºÑ‚Ñ‹, Ñ„Ð°ÐºÑ‚Ð¾Ñ€Ñ‹ Ð¸ ÑƒÑÑ‚Ñ€Ð¾Ð¹ÑÑ‚Ð²Ð°.", 16, "Muted"));
            var load = AccountChrome.Action("ÐžÐ±Ð½Ð¾Ð²Ð¸Ñ‚ÑŒ Ð¿Ñ€Ð¾Ñ„Ð¸Ð»ÑŒ", true);
            load.Clicked += async (_, _) => await LoadAsync();
            detail.Add(load);
            return;
        }
        detail.Add(AccountChrome.Text("Ð›Ð¾Ð³Ð¸Ð½: " + (profile.Login ?? "Ð½ÐµÐ´Ð¾ÑÑ‚ÑƒÐ¿ÐµÐ½"), 16, "Ink"));
        foreach (var item in profile.Contacts)
            detail.Add(AccountChrome.Text($"{item.Channel}: {item.Value}{(item.Verified ? "" : " (Ð½Ðµ Ð¿Ð¾Ð´Ñ‚Ð²ÐµÑ€Ð¶Ð´Ñ‘Ð½)")}", 16, "Muted"));
        detail.Add(AccountChrome.Text($"Ð¤Ð°ÐºÑ‚Ð¾Ñ€Ñ‹: {profile.Factors.Length}. Ð ÐµÐ·ÐµÑ€Ð²Ð½Ñ‹Ñ… ÐºÐ¾Ð´Ð¾Ð²: {profile.BackupRemaining}.", 16, "Muted"));
        detail.Add(AccountChrome.Text($"Ð£ÑÑ‚Ñ€Ð¾Ð¹ÑÑ‚Ð²Ð°: {profile.Devices.Length}.", 16, "Muted"));
        var refresh = AccountChrome.Action("ÐžÐ±Ð½Ð¾Ð²Ð¸Ñ‚ÑŒ Ð¿Ñ€Ð¾Ñ„Ð¸Ð»ÑŒ");
        refresh.Clicked += async (_, _) => await LoadAsync();
        detail.Add(refresh);
        var logout = AccountChrome.Action("Ð’Ñ‹Ð¹Ñ‚Ð¸");
        logout.Clicked += async (_, _) =>
        {
            await workspace.Session.LockAsync(true);
            workspace.ClearSecrets();
            workspace.Profile = null;
            workspace.Gate = WorkspaceGate.SignIn;
            workspace.Notify();
        };
        detail.Add(logout);
    }

    private void RenderPassword()
    {
        detail.Add(password);
        var reauth = AccountChrome.Action("ÐŸÐ¾Ð´Ñ‚Ð²ÐµÑ€Ð´Ð¸Ñ‚ÑŒ Ð¿Ð°Ñ€Ð¾Ð»ÑŒ", true);
        reauth.Clicked += async (_, _) => await ReauthAsync("/account/password");
        detail.Add(reauth);
        if (workspace.Grants.Matches("/account/password"))
        {
            detail.Add(nextPassword);
            var change = AccountChrome.Action("Ð¡Ð¼ÐµÐ½Ð¸Ñ‚ÑŒ Ð¿Ð°Ñ€Ð¾Ð»ÑŒ", true);
            change.Clicked += async (_, _) =>
            {
                try
                {
                    var grant = ConsumeGrant("/account/password");
                    await workspace.Account.ChangePasswordAsync(grant.GrantId, nextPassword.Text ?? "", default);
                    ClearSecrets();
                    workspace.Profile = null;
                    workspace.Gate = WorkspaceGate.SignIn;
                    workspace.Status = "ÐŸÐ°Ñ€Ð¾Ð»ÑŒ Ð¸Ð·Ð¼ÐµÐ½Ñ‘Ð½. Ð’Ð¾Ð¹Ð´Ð¸ ÑÐ½Ð¾Ð²Ð°.";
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
        var start = AccountChrome.Action("ÐžÑ‚Ð¿Ñ€Ð°Ð²Ð¸Ñ‚ÑŒ ÐºÐ¾Ð´", true);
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
            detail.Add(AccountChrome.Text($"Ð•ÑÐ»Ð¸ ÐºÐ°Ð½Ð°Ð» Ð´Ð¾ÑÑ‚ÑƒÐ¿ÐµÐ½, ÐºÐ¾Ð´ Ð¾Ñ‚Ð¿Ñ€Ð°Ð²Ð»ÐµÐ½ Ð½Ð° {mask}.", 16, "Muted"));
            detail.Add(code);
            var verify = AccountChrome.Action("ÐŸÐ¾Ð´Ñ‚Ð²ÐµÑ€Ð´Ð¸Ñ‚ÑŒ ÐºÐ¾Ð½Ñ‚Ð°ÐºÑ‚", true);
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
            var remove = AccountChrome.Action("Ð£Ð´Ð°Ð»Ð¸Ñ‚ÑŒ Ñ„Ð°ÐºÑ‚Ð¾Ñ€");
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
                Children = { AccountChrome.Text(factor.Method + " Â· " + factor.CreatedAt.UtcDateTime.ToString("u"), 16, "Ink"), remove }
            }));
        }
        detail.Add(password);
        var start = AccountChrome.Action(method == "totp" ? "ÐŸÐ¾Ð´ÐºÐ»ÑŽÑ‡Ð¸Ñ‚ÑŒ Ð¿Ñ€Ð¸Ð»Ð¾Ð¶ÐµÐ½Ð¸Ðµ" : "ÐŸÐ¾Ð´ÐºÐ»ÑŽÑ‡Ð¸Ñ‚ÑŒ ÐºÐ»ÑŽÑ‡ Ð´Ð¾ÑÑ‚ÑƒÐ¿Ð°", true);
        start.Clicked += async (_, _) => await StartFactorAsync(method);
        detail.Add(start);
        if (workspace.Setup != null)
        {
            if (workspace.Setup.Uri != null)
                detail.Add(AccountChrome.Text(workspace.Setup.Uri, 16, "Ink"));
            detail.Add(code);
            var verify = AccountChrome.Action("ÐŸÐ¾Ð´Ñ‚Ð²ÐµÑ€Ð´Ð¸Ñ‚ÑŒ Ñ„Ð°ÐºÑ‚Ð¾Ñ€", true);
            verify.Clicked += async (_, _) => await VerifyFactorAsync();
            detail.Add(verify);
        }
        if (workspace.Backup != null)
            RenderBackupCodes();
        RenderChallenge();
    }

    private void RenderBackup()
    {
        detail.Add(AccountChrome.Text($"ÐžÑÑ‚Ð°Ð»Ð¾ÑÑŒ ÐºÐ¾Ð´Ð¾Ð²: {workspace.Profile?.BackupRemaining ?? 0}. ÐÐ¾Ð²Ñ‹Ðµ ÐºÐ¾Ð´Ñ‹ Ð¿Ð¾ÐºÐ°Ð·Ñ‹Ð²Ð°ÑŽÑ‚ÑÑ Ð¾Ð´Ð¸Ð½ Ñ€Ð°Ð·.", 16, "Muted"));
        detail.Add(password);
        var rotate = AccountChrome.Action("Ð’Ñ‹Ð¿ÑƒÑÑ‚Ð¸Ñ‚ÑŒ Ð½Ð¾Ð²Ñ‹Ðµ ÐºÐ¾Ð´Ñ‹", true);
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
        detail.Add(AccountChrome.Text("Ð¡Ð¾Ñ…Ñ€Ð°Ð½Ð¸ ÐºÐ¾Ð´Ñ‹ Ð¾Ñ‚Ð´ÐµÐ»ÑŒÐ½Ð¾. ÐÐ²Ñ‚Ð¾Ð¼Ð°Ñ‚Ð¸Ñ‡ÐµÑÐºÐ¾Ðµ ÐºÐ¾Ð¿Ð¸Ñ€Ð¾Ð²Ð°Ð½Ð¸Ðµ Ð¾Ñ‚ÐºÐ»ÑŽÑ‡ÐµÐ½Ð¾.", 16, "Muted"));
        if (!workspace.BackupAcknowledged)
        {
            foreach (var item in workspace.Backup!.Codes)
                detail.Add(AccountChrome.Text($"{item.Number}. {item.Code}", 16, "Ink"));
            var saved = AccountChrome.Action("Ð¯ ÑÐ¾Ñ…Ñ€Ð°Ð½Ð¸Ð» ÐºÐ¾Ð´Ñ‹ â€” Ð¿ÐµÑ€ÐµÐ¹Ñ‚Ð¸ Ðº Ð¿Ñ€Ð¾Ð²ÐµÑ€ÐºÐµ", true);
            saved.Clicked += (_, _) =>
            {
                workspace.BackupAcknowledged = true;
                Render();
            };
            detail.Add(saved);
            return;
        }
        detail.Add(AccountChrome.Text($"Ð’Ð²ÐµÐ´Ð¸ ÐºÐ¾Ð´ Ð½Ð¾Ð¼ÐµÑ€ {workspace.Backup!.VerifyNumber}.", 16, "Muted"));
        detail.Add(code);
        var confirm = AccountChrome.Action("ÐŸÐ¾Ð´Ñ‚Ð²ÐµÑ€Ð´Ð¸Ñ‚ÑŒ ÑÐ¾Ñ…Ñ€Ð°Ð½ÐµÐ½Ð¸Ðµ", true);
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
        var cancel = AccountChrome.Action("ÐžÑ‚Ð¼ÐµÐ½Ð¸Ñ‚ÑŒ Ð²Ñ‹Ð¿ÑƒÑÐº");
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
            row.Add(AccountChrome.Text((device.Current ? "Ð­Ñ‚Ð¾ ÑƒÑÑ‚Ñ€Ð¾Ð¹ÑÑ‚Ð²Ð¾" : "Ð”Ñ€ÑƒÐ³Ð¾Ðµ ÑƒÑÑ‚Ñ€Ð¾Ð¹ÑÑ‚Ð²Ð¾") +
                " Â· Ð´Ð¾ " + device.NotAfter.UtcDateTime.ToString("u"), 16, "Ink"));
            if (device.Current)
            {
                var renew = AccountChrome.Action("ÐŸÑ€Ð¾Ð´Ð»Ð¸Ñ‚ÑŒ ÑÐµÑ€Ñ‚Ð¸Ñ„Ð¸ÐºÐ°Ñ‚");
                renew.Clicked += async (_, _) =>
                {
                    try { await workspace.Account.RenewAsync(default); await LoadAsync(); }
                    catch (Exception ex) { workspace.Fail(ex); Render(); }
                };
                row.Add(renew);
            }
            var revoke = AccountChrome.Action("ÐžÑ‚Ð¾Ð·Ð²Ð°Ñ‚ÑŒ ÑƒÑÑ‚Ñ€Ð¾Ð¹ÑÑ‚Ð²Ð¾");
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
        var enable = AccountChrome.Action("Ð’ÐºÐ»ÑŽÑ‡Ð¸Ñ‚ÑŒ Ñ€Ð°Ð·Ð±Ð»Ð¾ÐºÐ¸Ñ€Ð¾Ð²ÐºÑƒ ÑƒÑÑ‚Ñ€Ð¾Ð¹ÑÑ‚Ð²Ð°", true);
        enable.Clicked += async (_, _) =>
        {
            if (!await workspace.Biometric.IsAvailableAsync(default))
            {
                workspace.Error = "Ð Ð°Ð·Ð±Ð»Ð¾ÐºÐ¸Ñ€Ð¾Ð²ÐºÐ° ÑƒÑÑ‚Ñ€Ð¾Ð¹ÑÑ‚Ð²Ð° Ð½ÐµÐ´Ð¾ÑÑ‚ÑƒÐ¿Ð½Ð°. ÐžÑÑ‚Ð°Ð½ÐµÑ‚ÑÑ Ð²Ñ…Ð¾Ð´ Ñ Ð¿Ð°Ñ€Ð¾Ð»ÐµÐ¼.";
                Render();
                return;
            }
            await workspace.Lock.SetBiometricAsync(true);
            workspace.Error = null;
            Render();
        };
        var disable = AccountChrome.Action("ÐžÑ‚ÐºÐ»ÑŽÑ‡Ð¸Ñ‚ÑŒ Ð»Ð¾ÐºÐ°Ð»ÑŒÐ½ÑƒÑŽ Ñ€Ð°Ð·Ð±Ð»Ð¾ÐºÐ¸Ñ€Ð¾Ð²ÐºÑƒ");
        disable.Clicked += async (_, _) =>
        {
            await workspace.Lock.SetBiometricAsync(false);
            Render();
        };
        detail.Add(AccountChrome.Text("ÐŸÐ¾ÑÐ»Ðµ Ð²Ð¾Ð·Ð²Ñ€Ð°Ñ‰ÐµÐ½Ð¸Ñ Ð¸Ð· Ñ„Ð¾Ð½Ð° Ð½ÑƒÐ¶Ð½Ð° Ñ€Ð°Ð·Ð±Ð»Ð¾ÐºÐ¸Ñ€Ð¾Ð²ÐºÐ° ÐžÐ¡ Ð¸Ð»Ð¸ Ð¿Ð¾Ð²Ñ‚Ð¾Ñ€Ð½Ñ‹Ð¹ Ð²Ñ…Ð¾Ð´. Ð‘Ð¸Ð¾Ð¼ÐµÑ‚Ñ€Ð¸Ñ Ð½Ðµ Ð·Ð°Ð¼ÐµÐ½ÑÐµÑ‚ ÑÐµÑ€Ð²ÐµÑ€Ð½Ñ‹Ð¹ Ñ„Ð°ÐºÑ‚Ð¾Ñ€.", 16, "Muted"));
        detail.Add(enable);
        detail.Add(disable);
    }

    private void RenderTheme()
    {
        foreach (var (title, theme) in new[] { ("ÐšÐ°Ðº Ð² ÑÐ¸ÑÑ‚ÐµÐ¼Ðµ", AppTheme.Unspecified),
            ("Ð¡Ð²ÐµÑ‚Ð»Ð¾Ðµ", AppTheme.Light), ("Ð¢Ñ‘Ð¼Ð½Ð¾Ðµ", AppTheme.Dark) })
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

    /// <summary>ÐžÑ‚ÐºÑ€Ñ‹Ð²Ð°ÐµÑ‚ ÑÐ¿Ð¸ÑÐ¾Ðº Ñ‚Ð¾Ð»ÑŒÐºÐ¾ Ð² Ð°ÐºÑ‚Ð¸Ð²Ð½Ð¾Ð¼ Ñ€Ð°Ð·Ð´ÐµÐ»Ðµ Ð½Ð°ÑÑ‚Ñ€Ð¾ÐµÐº.</summary>
    private void RenderBanks()
    {
        detail.Add(banks);
        if (workspace.Gate == WorkspaceGate.Ready && IsVisible) banks.Open();
    }

    /// <summary>Ð—Ð°ÐºÑ€Ñ‹Ð²Ð°ÐµÑ‚ Ð¿Ð¾Ð´Ñ‚Ð²ÐµÑ€Ð¶Ð´ÐµÐ½Ð¸Ðµ Ð´Ð¾ Ð¿ÐµÑ€ÐµÑ…Ð¾Ð´Ð° Ðº Ð¼ÐµÐ½ÑŽ Ð½Ð°ÑÑ‚Ñ€Ð¾ÐµÐº.</summary>
    public bool HandleBankBack() => workspace.SettingsSection == "banks" && banks.HandleBack();

    /// <summary>Ð¡Ð±Ñ€Ð°ÑÑ‹Ð²Ð°ÐµÑ‚ Ð²Ñ€ÐµÐ¼ÐµÐ½Ð½Ð¾Ðµ ÑÐ¾ÑÑ‚Ð¾ÑÐ½Ð¸Ðµ Ð¿Ñ€Ð¸ ÑÐ¼ÐµÐ½Ðµ Ð²ÐºÐ»Ð°Ð´ÐºÐ¸.</summary>
    public void CloseBanks() => banks.ClearSensitive();

    /// <summary>ÐŸÐ¾ÐºÐ°Ð·Ñ‹Ð²Ð°ÐµÑ‚ Ð´Ð¾ÑÑ‚ÑƒÐ¿Ð½Ñ‹Ðµ ÑÐ¿Ð¾ÑÐ¾Ð±Ñ‹ Ð¿Ð¾Ð²Ñ‚Ð¾Ñ€Ð½Ð¾Ð³Ð¾ Ð¿Ð¾Ð´Ñ‚Ð²ÐµÑ€Ð¶Ð´ÐµÐ½Ð¸Ñ.</summary>
    private void RenderChallenge()
    {
        if (workspace.Challenge == null)
            return;
        detail.Add(AccountChrome.Text("ÐŸÐ¾Ð´Ñ‚Ð²ÐµÑ€Ð´Ð¸ Ð²Ñ‚Ð¾Ñ€Ð¾Ð¹ Ñ„Ð°ÐºÑ‚Ð¾Ñ€.", 16, "Muted"));
        if (workspace.Challenge.Methods.Contains("totp"))
        {
            detail.Add(code);
            var verify = AccountChrome.Action("ÐŸÐ¾Ð´Ñ‚Ð²ÐµÑ€Ð´Ð¸Ñ‚ÑŒ Ð´ÐµÐ¹ÑÑ‚Ð²Ð¸Ðµ", true);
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
            var passkey = AccountChrome.Action("ÐŸÐ¾Ð´Ñ‚Ð²ÐµÑ€Ð´Ð¸Ñ‚ÑŒ ÐºÐ»ÑŽÑ‡Ð¾Ð¼ Ð´Ð¾ÑÑ‚ÑƒÐ¿Ð°");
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
    }
}

