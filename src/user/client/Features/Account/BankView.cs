using FinanceAI.Core.Account;

namespace FinanceAI.Features.Account;

/// <summary>ÐŸÐ¾ÐºÐ°Ð·Ñ‹Ð²Ð°ÐµÑ‚ Ð²Ñ‹Ð±Ð¾Ñ€ Ð±Ð°Ð½ÐºÐ° Ð¸ Ð¿Ð¾Ð´Ñ‚Ð²ÐµÑ€Ð¶Ð´ÐµÐ½Ð¸Ðµ Ð¸Ð·Ð¼ÐµÐ½ÐµÐ½Ð¸Ñ ÑÐ¿Ð¸ÑÐºÐ° Ð±ÐµÐ· Ð±Ð°Ð½ÐºÐ¾Ð²ÑÐºÐ¸Ñ… ÑÐµÐºÑ€ÐµÑ‚Ð¾Ð².</summary>
internal sealed class BankView : ContentView
{
    private const string Privacy = BankClient.Disclosure + "\n\nFinance AI Ð½Ðµ ÑÐ¾Ð±Ð¸Ñ€Ð°ÐµÑ‚ Ð¸ Ð½Ðµ Ñ…Ñ€Ð°Ð½Ð¸Ñ‚ Ð±Ð°Ð½ÐºÐ¾Ð²ÑÐºÐ¸Ðµ Ð¿Ð°Ñ€Ð¾Ð»Ð¸, ÐºÐ¾Ð´Ñ‹ Ð¸Ð· Ð¡ÐœÐ¡, " +
        "Ñ„Ð°Ð¹Ð»Ñ‹ cookie Ð¸ Ð´Ð°Ð½Ð½Ñ‹Ðµ Ð±Ð°Ð½ÐºÐ¾Ð²ÑÐºÐ¸Ñ… ÑÐµÑÑÐ¸Ð¹. Ð’Ñ…Ð¾Ð´Ð¸ Ð² Ð±Ð°Ð½Ðº Ñ‚Ð¾Ð»ÑŒÐºÐ¾ Ð½Ð° ÑÐ°Ð¹Ñ‚Ðµ Ð¸Ð»Ð¸ Ð² Ð¿Ñ€Ð¸Ð»Ð¾Ð¶ÐµÐ½Ð¸Ð¸ Ð±Ð°Ð½ÐºÐ°.";
    private readonly AccountWorkspace workspace;
    private readonly VerticalStackLayout stack = AccountChrome.Column();
    private readonly bool settingsMode;
    private BankConnection? review;
    private string? owner;
    private string? error;
    private string? notice;
    private bool busy;
    private bool checkedPrompt;
    private int generation;
    private CancellationTokenSource? read;

    /// <summary>Ð˜ÑÐ¿Ð¾Ð»ÑŒÐ·ÑƒÐµÑ‚ Ð¿Ñ€Ð¾ÐºÑ€ÑƒÑ‚ÐºÑƒ Ñ€Ð¾Ð´Ð¸Ñ‚ÐµÐ»ÑŒÑÐºÐ¾Ð³Ð¾ ÑÐºÑ€Ð°Ð½Ð°.</summary>
    public BankView(AccountWorkspace workspace, bool settingsMode = false)
    {
        this.workspace = workspace;
        this.settingsMode = settingsMode;
        Content = stack;
        workspace.Lock.RegisterClear(ClearSensitive);
    }

    /// <summary>ÐÐ°Ñ‡Ð¸Ð½Ð°ÐµÑ‚ Ð¾Ð´Ð½Ñƒ Ð¿Ñ€Ð¾Ð²ÐµÑ€ÐºÑƒ Ð¿Ñ€Ð¸ Ð²Ñ…Ð¾Ð´Ðµ Ð¸Ð»Ð¸ Ð¾Ñ‚ÐºÑ€Ñ‹Ñ‚Ð¸Ð¸ Ñ€Ð°Ð·Ð´ÐµÐ»Ð°.</summary>
    public void Open()
    {
        if (owner != null && owner == workspace.Profile?.Subject) return;
        ClearSensitive();
        owner = workspace.Profile?.Subject;
        if (owner == null)
        {
            if (!settingsMode) Exit(false);
            else stack.Add(AccountChrome.Text("Ð—Ð°Ð³Ñ€ÑƒÐ¶Ð°ÐµÐ¼ Ð±Ð°Ð½ÐºÐ¸â€¦", 16, "Muted"));
            return;
        }
        _ = LoadAsync();
    }

    /// <summary>ÐŸÑ€Ð¾Ð²ÐµÑ€ÑÐµÑ‚ Ð°ÐºÑ‚ÑƒÐ°Ð»ÑŒÐ½Ð¾ÑÑ‚ÑŒ Ñ€ÐµÐ·ÑƒÐ»ÑŒÑ‚Ð°Ñ‚Ð° Ð¿Ð¾ÑÐ»Ðµ ÑÐ¼ÐµÐ½Ñ‹ ÑÐºÑ€Ð°Ð½Ð° Ð¸Ð»Ð¸ Ð²Ð»Ð°Ð´ÐµÐ»ÑŒÑ†Ð°.</summary>
    private bool Active(int entry) => generation == entry && owner == workspace.Profile?.Subject &&
        workspace.Gate == (settingsMode ? WorkspaceGate.Ready : WorkspaceGate.BankPrompt) &&
        (!settingsMode || workspace.SettingsSection == "banks");

    /// <summary>ÐžÐ±Ð½Ð¾Ð²Ð»ÑÐµÑ‚ ÑÐ¿Ð¸ÑÐ¾Ðº Ð±ÐµÐ· Ð¿Ð¾Ð²Ñ‚Ð¾Ñ€Ð½Ð¾Ð¹ Ð¾Ñ‚Ð¿Ñ€Ð°Ð²ÐºÐ¸ Ð¿Ñ€ÐµÐ´Ñ‹Ð´ÑƒÑ‰ÐµÐ³Ð¾ Ð¸Ð·Ð¼ÐµÐ½ÐµÐ½Ð¸Ñ.</summary>
    private async Task LoadAsync()
    {
        if (busy || owner == null) return;
        int entry = generation;
        busy = true;
        error = notice = null;
        review = null;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(workspace.CeremonyToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        read = timeout;
        Render();
        try
        {
            var result = await workspace.Banks.LoadAsync(owner, timeout.Token);
            if (!Active(entry)) return;
            if (!settingsMode && (!result.PromptFirstBank || workspace.Banks.Dismissed ||
                result.Banks.Any(x => x.Connected)))
            {
                Exit(false);
                return;
            }
            checkedPrompt = true;
        }
        catch (AccountFault fault) when (fault.Status == 401)
        {
            if (!Active(entry)) return;
            ClearSensitive();
            workspace.Gate = WorkspaceGate.SignIn;
            workspace.Notify();
        }
        catch (Exception)
        {
            if (!Active(entry)) return;
            if (!settingsMode) { Exit(false); return; }
            error = "ÐÐµ ÑƒÐ´Ð°Ð»Ð¾ÑÑŒ Ð·Ð°Ð³Ñ€ÑƒÐ·Ð¸Ñ‚ÑŒ Ð±Ð°Ð½ÐºÐ¸.";
        }
        finally
        {
            if (entry == generation)
            {
                read = null;
                busy = false;
                if (Active(entry)) Render();
            }
        }
    }

    /// <summary>ÐžÑ‚Ð¾Ð±Ñ€Ð°Ð¶Ð°ÐµÑ‚ Ð¿Ñ€Ð¾Ð²ÐµÑ€ÐºÑƒ, Ð²Ñ‹Ð±Ð¾Ñ€, Ð¿Ð¾Ð´Ñ‚Ð²ÐµÑ€Ð¶Ð´ÐµÐ½Ð¸Ðµ Ð¸Ð»Ð¸ Ð²Ð¾ÑÑÑ‚Ð°Ð½Ð¾Ð²Ð»ÐµÐ½Ð¸Ðµ Ð¿Ð¾ÑÐ»Ðµ Ð¾ÑˆÐ¸Ð±ÐºÐ¸.</summary>
    private void Render(BankConnection? focus = null)
    {
        stack.Clear();
        if (error != null)
        {
            stack.Add(AccountChrome.Text(error, 16, "Ink"));
            if (!settingsMode) AddExit();
            AddAction("ÐŸÐ¾Ð²Ñ‚Ð¾Ñ€Ð¸Ñ‚ÑŒ", () => _ = LoadAsync());
            return;
        }
        var current = workspace.Banks.Current;
        if (read != null || current == null)
        {
            stack.Add(AccountChrome.Text(settingsMode ? "Ð—Ð°Ð³Ñ€ÑƒÐ¶Ð°ÐµÐ¼ Ð±Ð°Ð½ÐºÐ¸â€¦" : "ÐŸÑ€Ð¾Ð²ÐµÑ€ÑÐµÐ¼ Ð¿Ð¾Ð´ÐºÐ»ÑŽÑ‡ÐµÐ½Ð¸Ñâ€¦", 16, "Muted"));
            if (!settingsMode) AddExit();
            return;
        }
        if (busy)
        {
            stack.Add(AccountChrome.Text(review?.Connected == true ? "Ð£Ð´Ð°Ð»ÑÐµÐ¼ Ð±Ð°Ð½Ðºâ€¦" : "Ð¡Ð¾Ñ…Ñ€Ð°Ð½ÑÐµÐ¼ Ð²Ñ‹Ð±Ð¾Ñ€â€¦", 16, "Muted"));
            if (!settingsMode) AddExit();
            return;
        }
        if (review is { } selected)
        {
            if (selected.Connected)
            {
                stack.Add(AccountChrome.Title("Ð£Ð´Ð°Ð»Ð¸Ñ‚ÑŒ Ð±Ð°Ð½Ðº Ð¸Ð· ÑÐ¿Ð¸ÑÐºÐ°?"));
                stack.Add(AccountChrome.Text(selected.Bank.Name, 16, "Ink"));
                FocusAfterLayout(AddAction("ÐžÑ‚Ð¼ÐµÐ½Ð°", CancelReview));
                AddAction("Ð£Ð´Ð°Ð»Ð¸Ñ‚ÑŒ", () => _ = SaveAsync(selected));
                return;
            }
            stack.Add(AccountChrome.Title($"Ð¡Ð¾Ñ…Ñ€Ð°Ð½Ð¸Ñ‚ÑŒ Ð²Ñ‹Ð±Ð¾Ñ€ Ð±Ð°Ð½ÐºÐ° Â«{selected.Bank.Name}Â»?"));
            AddPrivacy();
            AddAction("Ð¡Ð¾Ñ…Ñ€Ð°Ð½Ð¸Ñ‚ÑŒ", () => _ = SaveAsync(selected), true);
            AddAction("ÐÐ°Ð·Ð°Ð´", CancelReview);
            if (!settingsMode) AddExit();
            return;
        }

        if (settingsMode)
        {
            if (notice != null) stack.Add(AccountChrome.Text(notice, 16, "Ink"));
            if (!current.Banks.Any(x => x.Connected))
                stack.Add(AccountChrome.Text("ÐŸÐ¾ÐºÐ° Ð½ÐµÑ‚ ÑÐ¾Ñ…Ñ€Ð°Ð½Ñ‘Ð½Ð½Ñ‹Ñ… Ð±Ð°Ð½ÐºÐ¾Ð².", 16, "Muted"));
            foreach (var saved in current.Banks.Where(x => x.Connected))
            {
                stack.Add(AccountChrome.Text(saved.Bank.Name, 16, "Ink"));
                var remove = AddAction("Ð£Ð´Ð°Ð»Ð¸Ñ‚ÑŒ", () => Select(saved));
                SemanticProperties.SetDescription(remove, $"Ð£Ð´Ð°Ð»Ð¸Ñ‚ÑŒ Ð±Ð°Ð½Ðº Â«{saved.Bank.Name}Â» Ð¸Ð· ÑÐ¿Ð¸ÑÐºÐ°");
                if (focus == saved) FocusAfterLayout(remove);
            }
            bool full = current.Banks.All(x => x.Connected);
            stack.Add(AccountChrome.Text(full ? "Ð’ÑÐµ Ð±Ð°Ð½ÐºÐ¸ ÑƒÐ¶Ðµ Ð´Ð¾Ð±Ð°Ð²Ð»ÐµÐ½Ñ‹." : "Ð”Ð¾Ð±Ð°Ð²Ð¸Ñ‚ÑŒ Ð±Ð°Ð½Ðº", 16, "Ink"));
        }
        else
        {
            stack.Add(AccountChrome.Title("Ð’Ñ‹Ð±ÐµÑ€Ð¸ Ð¿ÐµÑ€Ð²Ñ‹Ð¹ Ð±Ð°Ð½Ðº"));
            stack.Add(AccountChrome.Text("Ð”Ð¾Ð±Ð°Ð²Ð¸Ñ‚ÑŒ Ð±Ð°Ð½Ðº Ð¿Ð¾Ð·Ð¶Ðµ Ð¼Ð¾Ð¶Ð½Ð¾ Ð² Ñ€Ð°Ð·Ð´ÐµÐ»Ðµ Â«ÐÐ°ÑÑ‚Ñ€Ð¾Ð¹ÐºÐ¸Â» â†’ Â«Ð‘Ð°Ð½ÐºÐ¸Â».", 16, "Muted"));
            AddPrivacy();
            AddExit();
        }
        foreach (var bank in current.Banks.Where(x => !x.Connected))
        {
            var button = AddAction(bank.Bank.Name, () => Select(bank));
            SemanticProperties.SetHint(button, "ÐŸÑ€Ð¾Ð²ÐµÑ€Ð¸Ñ‚ÑŒ Ð²Ñ‹Ð±Ð¾Ñ€ Ð±Ð°Ð½ÐºÐ°");
            if (focus == bank) FocusAfterLayout(button);
        }
    }

    /// <summary>ÐžÐ±ÑŠÑÑÐ½ÑÐµÑ‚ Ð³Ñ€Ð°Ð½Ð¸Ñ†Ñ‹ ÑÐ¾Ñ…Ñ€Ð°Ð½ÑÐµÐ¼Ñ‹Ñ… Ð´Ð°Ð½Ð½Ñ‹Ñ….</summary>
    private void AddPrivacy()
    {
        stack.Add(AccountChrome.Text("Ð¡Ð¾Ñ…Ñ€Ð°Ð½ÑÐµÑ‚ÑÑ Ñ‚Ð¾Ð»ÑŒÐºÐ¾ Ð²Ñ‹Ð±Ð¾Ñ€ Ð±Ð°Ð½ÐºÐ°.", 16, "Ink"));
        stack.Add(AccountChrome.Text(Privacy, 16, "Muted"));
    }

    /// <summary>Ð¡Ð¾Ð·Ð´Ð°Ñ‘Ñ‚ Ð´Ð¾ÑÑ‚ÑƒÐ¿Ð½Ð¾Ðµ Ð´ÐµÐ¹ÑÑ‚Ð²Ð¸Ðµ Ñ‚Ð¾Ð»ÑŒÐºÐ¾ Ð´Ð»Ñ Ñ‚ÐµÐºÑƒÑ‰ÐµÐ³Ð¾ ÑÐºÑ€Ð°Ð½Ð°.</summary>
    private Button AddAction(string title, Action action, bool primary = false)
    {
        var button = AccountChrome.Action(title, primary);
        button.MinimumWidthRequest = 48;
        button.MinimumHeightRequest = 52;
        int entry = generation;
        button.Clicked += (_, _) =>
        {
            if (Active(entry) && button.Parent == stack) action();
        };
        stack.Add(button);
        return button;
    }

    /// <summary>ÐŸÐµÑ€ÐµÐ½Ð¾ÑÐ¸Ñ‚ Ñ„Ð¾ÐºÑƒÑ Ð¿Ð¾ÑÐ»Ðµ Ð¿Ð¾Ð´ÐºÐ»ÑŽÑ‡ÐµÐ½Ð¸Ñ ÐºÐ½Ð¾Ð¿ÐºÐ¸ Ðº Ð¾ÐºÐ½Ñƒ.</summary>
    private void FocusAfterLayout(Button button) => Dispatcher.Dispatch(() =>
    {
        if (button.Parent == stack) button.Focus();
    });

    /// <summary>ÐžÑÑ‚Ð°Ð²Ð»ÑÐµÑ‚ Ð²Ñ‹Ñ…Ð¾Ð´ Ð´Ð¾ÑÑ‚ÑƒÐ¿Ð½Ñ‹Ð¼ Ð²Ð¾ Ð²Ñ€ÐµÐ¼Ñ Ð·Ð°Ð¿Ñ€Ð¾ÑÐ°.</summary>
    private void AddExit() => AddAction(!checkedPrompt || busy || error != null ? "ÐŸÐµÑ€ÐµÐ¹Ñ‚Ð¸ Ð² Ñ‡Ð°Ñ‚" : "ÐŸÑ€Ð¾Ð¿ÑƒÑÑ‚Ð¸Ñ‚ÑŒ",
        () => Exit(checkedPrompt));

    /// <summary>ÐžÑ‚ÐºÑ€Ñ‹Ð²Ð°ÐµÑ‚ Ð¿Ð¾Ð´Ñ‚Ð²ÐµÑ€Ð¶Ð´ÐµÐ½Ð¸Ðµ Ð±ÐµÐ· Ð·Ð°Ð¿Ð¸ÑÐ¸.</summary>
    private void Select(BankConnection bank)
    {
        review = bank;
        Render();
    }

    /// <summary>Ð’Ð¾Ð·Ð²Ñ€Ð°Ñ‰Ð°ÐµÑ‚ Ñ„Ð¾ÐºÑƒÑ Ð½Ð° Ð²Ñ‹Ð±Ñ€Ð°Ð½Ð½Ñ‹Ð¹ Ð±Ð°Ð½Ðº.</summary>
    private void CancelReview()
    {
        var previous = review;
        review = null;
        Render(previous);
    }

    /// <summary>ÐžÐ±Ñ€Ð°Ð±Ð°Ñ‚Ñ‹Ð²Ð°ÐµÑ‚ ÑÐ¸ÑÑ‚ÐµÐ¼Ð½Ñ‹Ð¹ Ð²Ð¾Ð·Ð²Ñ€Ð°Ñ‚ Ð´Ð¾ Ñ€Ð¾Ð´Ð¸Ñ‚ÐµÐ»ÑŒÑÐºÐ¾Ð¹ Ð½Ð°Ð²Ð¸Ð³Ð°Ñ†Ð¸Ð¸.</summary>
    public bool HandleBack()
    {
        if (review != null && !busy && error == null) CancelReview();
        else if (!settingsMode) Exit(checkedPrompt);
        else return false;
        return true;
    }

    /// <summary>ÐžÑ‚Ð¿Ñ€Ð°Ð²Ð»ÑÐµÑ‚ Ð¿Ð¾Ð´Ñ‚Ð²ÐµÑ€Ð¶Ð´Ñ‘Ð½Ð½Ð¾Ðµ Ð¸Ð·Ð¼ÐµÐ½ÐµÐ½Ð¸Ðµ Ð¾Ð´Ð¸Ð½ Ñ€Ð°Ð· Ð¸ Ð¿Ñ€Ð¾Ð²ÐµÑ€ÑÐµÑ‚ Ð¾Ð±Ð½Ð¾Ð²Ð»Ñ‘Ð½Ð½Ñ‹Ð¹ ÑÐ¿Ð¸ÑÐ¾Ðº.</summary>
    private async Task SaveAsync(BankConnection selected)
    {
        if (busy || owner == null) return;
        int entry = generation;
        busy = true;
        Render();
        try
        {
            string id = selected.Bank.ProviderId;
            var token = workspace.CeremonyToken;
            if (!settingsMode)
            {
                await workspace.Banks.SaveFirstAsync(owner, id, token);
                if (!Active(entry)) return;
                Exit(false);
                SemanticScreenReader.Default.Announce("Ð‘Ð°Ð½Ðº ÑÐ¾Ñ…Ñ€Ð°Ð½Ñ‘Ð½");
                return;
            }
            if (selected.Connected) await workspace.Banks.RemoveAsync(owner, id, token);
            else await workspace.Banks.AddAsync(owner, id, token);
            if (!Active(entry)) return;
            if (workspace.Banks.Current?.Banks.Any(x => x.Bank.ProviderId == id && x.Connected != selected.Connected) != true)
                throw new InvalidDataException();
            notice = selected.Connected ? "Ð‘Ð°Ð½Ðº ÑƒÐ´Ð°Ð»Ñ‘Ð½ Ð¸Ð· ÑÐ¿Ð¸ÑÐºÐ°" : "Ð‘Ð°Ð½Ðº ÑÐ¾Ñ…Ñ€Ð°Ð½Ñ‘Ð½";
        }
        catch (Exception)
        {
            if (!Active(entry)) return;
            error = "Ð ÐµÐ·ÑƒÐ»ÑŒÑ‚Ð°Ñ‚ Ð¿Ð¾ÐºÐ° Ð½ÐµÐ¸Ð·Ð²ÐµÑÑ‚ÐµÐ½. ÐžÐ±Ð½Ð¾Ð²Ð¸ ÑÐ¿Ð¸ÑÐ¾Ðº Ð±Ð°Ð½ÐºÐ¾Ð².";
        }
        finally
        {
            if (Active(entry))
            {
                busy = false;
                review = null;
                Render();
            }
        }
    }

    /// <summary>ÐžÑ‚ÐºÑ€Ñ‹Ð²Ð°ÐµÑ‚ Ñ‡Ð°Ñ‚ ÑÑ€Ð°Ð·Ñƒ, Ð½Ðµ Ð¾Ð¶Ð¸Ð´Ð°Ñ Ð·Ð°Ð¿Ð¸ÑÐ¸ Ñ€ÐµÑˆÐµÐ½Ð¸Ñ Ð¾ Ð¿Ñ€Ð¾Ð¿ÑƒÑÐºÐµ.</summary>
    private void Exit(bool dismiss)
    {
        if (workspace.Gate != WorkspaceGate.BankPrompt) return;
        string? subject = owner;
        ClearSensitive();
        if (dismiss && subject != null) _ = DismissAsync(subject, workspace.CeremonyToken);
        workspace.Gate = WorkspaceGate.Ready;
        workspace.Notify();
    }

    /// <summary>ÐžÑÑ‚Ð°Ð²Ð»ÑÐµÑ‚ Ð¾Ñ‚Ð»Ð¾Ð¶ÐµÐ½Ð½ÑƒÑŽ ÑÐ¸Ð½Ñ…Ñ€Ð¾Ð½Ð¸Ð·Ð°Ñ†Ð¸ÑŽ ÐºÐ¾Ð¾Ñ€Ð´Ð¸Ð½Ð°Ñ‚Ð¾Ñ€Ñƒ Ð¿Ñ€Ð¸ Ð½ÐµÐ´Ð¾ÑÑ‚ÑƒÐ¿Ð½Ð¾ÑÑ‚Ð¸ ÑÐµÑ‚Ð¸.</summary>
    private async Task DismissAsync(string subject, CancellationToken token)
    {
        try { await workspace.Banks.DismissAsync(subject, token); }
        catch (Exception) { /* ÐžÑˆÐ¸Ð±ÐºÐ° Ð·Ð°Ð¿Ð¸ÑÐ¸ Ð½Ðµ Ð´Ð¾Ð»Ð¶Ð½Ð° Ð±Ð»Ð¾ÐºÐ¸Ñ€Ð¾Ð²Ð°Ñ‚ÑŒ Ñ‡Ð°Ñ‚. */ }
    }

    /// <summary>Ð¡Ð±Ñ€Ð°ÑÑ‹Ð²Ð°ÐµÑ‚ Ð²Ñ‹Ð±Ð¾Ñ€, Ð¿Ð¾Ð´Ñ‚Ð²ÐµÑ€Ð¶Ð´ÐµÐ½Ð¸Ðµ Ð¸ ÑƒÑÑ‚Ð°Ñ€ÐµÐ²ÑˆÐ¸Ðµ Ð¾Ð±Ñ€Ð°Ð±Ð¾Ñ‚Ñ‡Ð¸ÐºÐ¸ Ð¿Ñ€Ð¸ Ð²Ñ‹Ñ…Ð¾Ð´Ðµ Ð¸Ð»Ð¸ Ð±Ð»Ð¾ÐºÐ¸Ñ€Ð¾Ð²ÐºÐµ.</summary>
    public void ClearSensitive()
    {
        generation++;
        read?.Cancel();
        read = null;
        if (owner != null) workspace.Banks.ExitEntry();
        owner = null;
        checkedPrompt = busy = false;
        review = null;
        error = notice = null;
        stack.Clear();
    }
}

