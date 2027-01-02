using FinanceAI.Core.Account;

namespace FinanceAI.Features.Account;

/// <summary>Показывает выбор поставщика, статусы и подтверждение без банковских секретов.</summary>
internal sealed class BankView : ContentView
{
    private readonly AccountWorkspace workspace;
    private readonly VerticalStackLayout stack = AccountChrome.Column();
    private readonly ProviderLoginView login = new();
    private readonly bool settingsMode;
    private BankConnection? review;
    private BankConnection? pendingRemove;
    private bool adding;
    private bool replacing;
    private bool confirmingReplace;
    private string? owner;
    private string? error;
    private string? notice;
    private bool busy;
    private bool checkedPrompt;
    private int generation;
    private CancellationTokenSource? read;

    /// <summary>Использует прокрутку родительского экрана.</summary>
    public BankView(AccountWorkspace workspace, bool settingsMode = false)
    {
        this.workspace = workspace;
        this.settingsMode = settingsMode;
        Content = stack;
        login.LoginEnded += OnLoginEnded;
        workspace.Lock.RegisterClear(ClearSensitive);
    }

    /// <summary>Начинает одну проверку при входе или открытии раздела.</summary>
    public void Open()
    {
        if (owner != null && owner == workspace.Profile?.Subject)
            return;
        ClearSensitive();
        owner = workspace.Profile?.Subject;
        if (owner == null)
        {
            if (!settingsMode)
                Exit(false);
            else
                stack.Add(AccountChrome.Text("Загружаем банки…", 16, "Muted"));
            return;
        }

        _ = LoadAsync();
    }

    /// <summary>Проверяет актуальность результата после смены экрана или владельца.</summary>
    private bool Active(int entry) => generation == entry && owner == workspace.Profile?.Subject &&
        workspace.Gate == (settingsMode ? WorkspaceGate.Ready : WorkspaceGate.BankPrompt) &&
        (!settingsMode || workspace.SettingsSection == "banks");

    /// <summary>Обновляет список без повторной отправки предыдущего изменения.</summary>
    private async Task LoadAsync()
    {
        if (busy || owner == null)
            return;
        int entry = generation;
        busy = true;
        error = notice = null;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(workspace.CeremonyToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        read = timeout;
        Render();
        try
        {
            var result = await workspace.Banks.LoadAsync(owner, timeout.Token);
            if (!Active(entry))
                return;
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
            if (!Active(entry))
                return;
            ClearSensitive();
            workspace.Gate = WorkspaceGate.SignIn;
            workspace.Notify();
        }
        catch (Exception)
        {
            if (!Active(entry))
                return;
            error = "Результат пока неизвестен.";
        }
        finally
        {
            if (entry == generation)
            {
                read = null;
                busy = false;
                if (Active(entry))
                    Render();
            }
        }
    }

    /// <summary>Отображает проверку, выбор, подтверждение, вход или восстановление после ошибки.</summary>
    private void Render(BankConnection? focus = null)
    {
        stack.Clear();
        if (error != null)
        {
            stack.Add(AccountChrome.Text(error, 16, "Ink"));
            if (!settingsMode)
                AddExit(forceChat: true);
            AddAction("Обновить статус", () => _ = LoadAsync());
            AddAction("Проверить статус", () => _ = LoadAsync());
            return;
        }

        var current = workspace.Banks.Current;
        if (read != null || current == null)
        {
            stack.Add(AccountChrome.Text(settingsMode ? "Загружаем банки…" : "Проверяем подключения…", 16, "Muted"));
            if (!settingsMode)
                AddExit(forceChat: true);
            return;
        }

        if (busy)
        {
            stack.Add(AccountChrome.Text("Подключается…", 16, "Muted"));
            if (!settingsMode)
                AddExit(forceChat: true);
            return;
        }

        if (login.IsActive)
        {
            stack.Add(login);
            if (login.TokenMode)
            {
                AddAction(login.ReplaceMode ? "Заменить токен" : "Подключить Т-Инвестиции",
                    () => _ = SubmitTokenAsync(), true);
                AddAction("Назад", CancelReview);
            }
            else
                AddLoginActions();
            if (!settingsMode)
                AddExit();
            return;
        }

        if (confirmingReplace)
        {
            stack.Add(AccountChrome.Title("Заменить токен Т-Инвестиции"));
            stack.Add(AccountChrome.Text(
                "Сначала подключение будет удалено. Если повторное подключение не удастся, прежний токен останется недоступен.",
                16, "Ink"));
            FocusAfterLayout(AddAction("Отмена", CancelReview));
            AddAction("Заменить токен", () => _ = ConfirmReplaceAsync(), true);
            return;
        }

        if (pendingRemove is { } removing)
        {
            bool broker = removing.Bank.ProviderId == "tinvest_mcp";
            stack.Add(AccountChrome.Title(broker
                ? "Удалить подключение к Т-Инвестиции?"
                : "Удалить банк из списка?"));
            stack.Add(AccountChrome.Text(
                broker
                    ? "Токен будет удалён из Finance AI и больше не будет использоваться. Чтобы отозвать его у брокера, удали токен в личном кабинете Т-Инвестиций."
                    : removing.Bank.Name,
                16, "Ink"));
            FocusAfterLayout(AddAction("Отмена", CancelReview));
            AddAction(broker ? "Удалить токен" : "Удалить", () => _ = RemoveAsync(removing));
            return;
        }

        if (review is { } selected)
        {
            RenderReview(selected);
            return;
        }

        if (settingsMode)
            RenderSettings(current, focus);
        else
            RenderChoice(current, focus);
    }

    private void RenderChoice(BankListResult current, BankConnection? focus)
    {
        stack.Add(AccountChrome.Title("Подключи первый банк или инвестиции"));
        stack.Add(AccountChrome.Text(
            "Выбери банк или подключи Т-Инвестиции. Можно сразу перейти в чат, а добавить всё позже в разделе «Настройки» → «Банки и инвестиции».",
            16, "Muted"));
        AddPrivacy();
        AddExit();
        foreach (var bank in current.Banks)
        {
            var button = AddAction(bank.Bank.Name, () => Select(bank));
            SemanticProperties.SetHint(button, "Проверить выбор подключения");
            if (focus == bank)
                FocusAfterLayout(button);
        }
    }

    private void RenderSettings(BankListResult current, BankConnection? focus)
    {
        if (notice != null)
            stack.Add(AccountChrome.Text(notice, 16, "Ink"));
        var connected = current.Banks.Where(x => x.State != "absent").ToArray();
        if (connected.Length == 0)
            stack.Add(AccountChrome.Text("Пока нет подключённых банков или инвестиций.", 16, "Muted"));
        if (adding)
        {
            stack.Add(AccountChrome.Text("Добавить подключение", 16, "Ink"));
            foreach (var bank in current.Banks)
            {
                if (bank.State != "absent")
                {
                    stack.Add(AccountChrome.Text($"{bank.Bank.Name} · {BankClient.StatusLabel(bank.State)}", 16, "Muted"));
                    continue;
                }

                var choice = AddAction(bank.Bank.Name, () => Select(bank));
                if (focus == bank)
                    FocusAfterLayout(choice);
            }

            AddAction("Назад", CancelReview);
            return;
        }

        if (connected.Length == current.Banks.Count)
            stack.Add(AccountChrome.Text("Все подключения уже добавлены.", 16, "Muted"));
        else
            AddAction("Добавить подключение", () => { adding = true; Render(); });

        foreach (var saved in connected)
        {
            stack.Add(AccountChrome.Text(saved.Bank.Name, 16, "Ink"));
            var badge = AccountChrome.Text(BankClient.StatusLabel(saved.State), 16, "Muted");
            SemanticProperties.SetDescription(badge, $"{saved.Bank.Name}, {BankClient.StatusLabel(saved.State)}");
            stack.Add(badge);
            if (saved.State is "login_required" or "auth_required")
            {
                AddAction("Обновить статус", () => _ = LoadAsync());
                AddAction("Подтвердить вход", () => _ = OpenLoginAsync(saved));
            }

            if (saved.Bank.ProviderId == "tinvest_mcp")
            {
                if (saved.State == "token_required")
                    AddAction("Подключить Т-Инвестиции", () => OpenToken(saved, replace: false));
                AddAction("Заменить токен", () =>
                {
                    confirmingReplace = true;
                    Render();
                });
                AddAction("Удалить токен", () =>
                {
                    pendingRemove = saved;
                    Render();
                });
            }
            else
                AddAction("Удалить", () =>
                {
                    pendingRemove = saved;
                    Render();
                });
            if (focus?.Bank.ProviderId == saved.Bank.ProviderId &&
                stack.Children.OfType<Button>().LastOrDefault() is { } last)
                FocusAfterLayout(last);
        }
    }

    private void RenderReview(BankConnection selected)
    {
        bool broker = selected.Bank.ProviderId == "tinvest_mcp";
        stack.Add(AccountChrome.Title(broker
            ? "Подключить Т-Инвестиции"
            : $"Подключить банк «{selected.Bank.Name}»?"));
        if (broker)
        {
            stack.Add(AccountChrome.Text(BankClient.InvestDisclosure, 16, "Muted"));
            AddAction("Подключить Т-Инвестиции", () => OpenToken(selected, replace: false), true);
        }
        else
        {
            stack.Add(AccountChrome.Text(BankClient.Disclosure, 16, "Muted"));
            if (selected.State != "absent")
                stack.Add(AccountChrome.Text(BankClient.StatusLabel(selected.State), 16, "Muted"));
            AddAction("Подключить", () => _ = ConnectAsync(selected), true);
        }

        AddAction("Назад", CancelReview);
        if (!settingsMode)
            AddExit();
        if (selected.State is "login_required" or "auth_required")
        {
            AddAction("Обновить статус", () => _ = LoadAsync());
            AddAction("Подтвердить вход", () => _ = OpenLoginAsync(selected));
        }
    }

    /// <summary>Показывает обе границы конфиденциальности до выбора.</summary>
    private void AddPrivacy()
    {
        stack.Add(AccountChrome.Text(BankClient.Disclosure, 16, "Muted"));
        stack.Add(AccountChrome.Text(BankClient.InvestDisclosure, 16, "Muted"));
    }

    private void AddLoginActions()
    {
        AddAction("Отправить ввод", () => _ = login.SubmitTypedAsync(workspace));
        AddAction("Enter", () => _ = login.SendControlAsync(workspace, "enter"));
        AddAction("Отмена", () => _ = CancelLoginAsync());
        AddAction("Обновить статус", () => _ = LoadAsync());
    }

    /// <summary>Создаёт доступное действие только для текущего экрана.</summary>
    private Button AddAction(string title, Action action, bool primary = false)
    {
        var button = AccountChrome.Action(title, primary);
        button.MinimumWidthRequest = 48;
        button.MinimumHeightRequest = 52;
        int entry = generation;
        button.Clicked += (_, _) =>
        {
            if (Active(entry) && (button.Parent == stack || login.IsActive))
                action();
        };
        stack.Add(button);
        return button;
    }

    /// <summary>Переносит фокус после подключения кнопки к окну.</summary>
    private void FocusAfterLayout(Button button) => Dispatcher.Dispatch(() =>
    {
        if (button.Parent == stack)
            button.Focus();
    });

    /// <summary>Оставляет выход доступным во время запроса.</summary>
    private void AddExit(bool forceChat = false) =>
        AddAction(!checkedPrompt || busy || error != null || forceChat ? "Перейти в чат" : "Пропустить",
            () => Exit(checkedPrompt && error == null && !busy));

    /// <summary>Открывает подтверждение без записи.</summary>
    private void Select(BankConnection bank)
    {
        adding = false;
        review = bank;
        Render();
    }

    /// <summary>Возвращает фокус на выбранного поставщика.</summary>
    private void CancelReview()
    {
        var previous = review ?? pendingRemove;
        review = null;
        pendingRemove = null;
        adding = false;
        confirmingReplace = false;
        replacing = false;
        login.Clear();
        Render(previous);
    }

    /// <summary>Обрабатывает системный возврат до родительской навигации.</summary>
    public bool HandleBack()
    {
        if (login.IsActive || review != null || pendingRemove != null || adding || confirmingReplace)
        {
            if (!busy)
                CancelReview();
            else if (!settingsMode)
                Exit(false);
            return true;
        }

        if (!settingsMode)
        {
            Exit(checkedPrompt && error == null && !busy);
            return true;
        }

        return false;
    }

    private async Task ConnectAsync(BankConnection selected)
    {
        if (busy || owner == null)
            return;
        int entry = generation;
        busy = true;
        Render();
        try
        {
            if (!settingsMode)
                await workspace.Banks.SaveFirstAsync(owner, selected.Bank.ProviderId, workspace.CeremonyToken);
            else
                await workspace.Banks.AddAsync(owner, selected.Bank.ProviderId, workspace.CeremonyToken);
            if (!Active(entry))
                return;
            var current = await workspace.Banks.LoadAsync(owner, workspace.CeremonyToken);
            if (!Active(entry))
                return;
            var link = current.Banks.Single(x => x.Bank.ProviderId == selected.Bank.ProviderId);
            if (link.State is "login_required" or "auth_required")
            {
                busy = false;
                review = link;
                await OpenLoginAsync(link);
                return;
            }

            notice = link.State == "ready" ? "Готово" : BankClient.StatusLabel(link.State);
            if (!settingsMode && link.State == "ready")
            {
                Exit(false);
                SemanticScreenReader.Default.Announce("Готово");
                return;
            }
        }
        catch (Exception)
        {
            if (!Active(entry))
                return;
            error = "Результат пока неизвестен.";
        }
        finally
        {
            if (Active(entry) && !login.IsActive)
            {
                busy = false;
                review = null;
                Render();
            }
        }
    }

    private async Task RemoveAsync(BankConnection selected)
    {
        if (busy || owner == null)
            return;
        int entry = generation;
        busy = true;
        Render();
        try
        {
            await workspace.Banks.RemoveAsync(owner, selected.Bank.ProviderId, workspace.CeremonyToken);
            if (!Active(entry))
                return;
            notice = selected.Bank.ProviderId == "tinvest_mcp"
                ? "Подключение Т-Инвестиции удалено."
                : "Банк удалён из списка";
            SemanticScreenReader.Default.Announce(notice);
        }
        catch (Exception)
        {
            if (!Active(entry))
                return;
            error = "Результат пока неизвестен.";
        }
        finally
        {
            if (Active(entry))
            {
                busy = false;
                pendingRemove = null;
                review = null;
                Render();
            }
        }
    }

    private void OpenToken(BankConnection selected, bool replace)
    {
        if (owner == null)
            return;
        review = selected;
        replacing = replace;
        login.ShowToken(owner, replace);
        Render();
    }

    private async Task ConfirmReplaceAsync()
    {
        if (busy || owner == null)
            return;
        int entry = generation;
        busy = true;
        confirmingReplace = false;
        Render();
        try
        {
            var link = await workspace.Banks.ReplaceTokenAsync(owner, workspace.CeremonyToken);
            if (!Active(entry))
                return;
            busy = false;
            OpenToken(link, replace: true);
        }
        catch (Exception)
        {
            if (!Active(entry))
                return;
            error = "Результат пока неизвестен.";
            busy = false;
            Render();
        }
    }

    private async Task SubmitTokenAsync()
    {
        if (busy || owner == null)
            return;
        if (!login.TryReadToken(out string token, out string message))
        {
            login.ShowError(message);
            return;
        }

        int entry = generation;
        var current = workspace.Banks.Current?.Banks.Single(x => x.Bank.ProviderId == "tinvest_mcp");
        busy = true;
        login.Clear();
        Render();
        try
        {
            if (current is null)
                throw new InvalidOperationException();
            if (!replacing && current.State == "absent")
            {
                if (!settingsMode)
                    await workspace.Banks.SaveFirstAsync(owner, "tinvest_mcp", workspace.CeremonyToken);
                else
                    await workspace.Banks.AddAsync(owner, "tinvest_mcp", workspace.CeremonyToken);
                current = (await workspace.Banks.LoadAsync(owner, workspace.CeremonyToken))
                    .Banks.Single(x => x.Bank.ProviderId == "tinvest_mcp");
            }

            var result = await workspace.Banks.SubmitTokenAsync(
                owner, current.Generation, token, workspace.CeremonyToken);
            token = string.Empty;
            if (!Active(entry))
                return;
            if (result.State != "ready")
            {
                error = result.State is "token_required" or "absent"
                    ? ProviderLoginView.RejectedToken
                    : result.State == "unavailable"
                        ? "Т-Инвестиции временно недоступны. Проверь статус позже."
                        : "Результат пока неизвестен.";
                return;
            }

            notice = replacing ? "Токен Т-Инвестиции заменён." : "Т-Инвестиции подключены.";
            SemanticScreenReader.Default.Announce(notice);
            if (!settingsMode)
            {
                Exit(false);
                return;
            }
        }
        catch (Exception)
        {
            token = string.Empty;
            if (!Active(entry))
                return;
            error = "Результат пока неизвестен.";
        }
        finally
        {
            if (Active(entry))
            {
                busy = false;
                review = null;
                replacing = false;
                Render();
            }
        }
    }

    private async Task OpenLoginAsync(BankConnection selected)
    {
        if (owner == null)
            return;
        review = selected;
        await login.ShowLoginAsync(workspace, owner, selected, workspace.CeremonyToken);
        if (owner != null)
            Render();
    }

    /// <summary>Закрывает кадр входа и сверяет список, пока банк не станет устойчивым.</summary>
    private void OnLoginEnded(string state) => _ = FinishLoginAsync(state);

    /// <summary>Возвращает владельца к списку банков после кадра или истечения входа.</summary>
    private async Task FinishLoginAsync(string state)
    {
        string? providerId = review?.Bank.ProviderId;
        login.Clear();
        if (owner == null)
            return;
        int entry = generation;
        if (state == "login_expired" || providerId == null)
        {
            review = null;
            _ = LoadAsync();
            return;
        }

        busy = true;
        error = notice = null;
        Render();
        try
        {
            var link = await workspace.Banks.WaitUntilLoginSettledAsync(
                owner, providerId, workspace.CeremonyToken);
            if (!Active(entry))
                return;
            notice = link.State == "ready" ? "Готово" : BankClient.StatusLabel(link.State);
            if (link.State == "ready")
            {
                review = null;
                if (!settingsMode)
                {
                    Exit(false);
                    SemanticScreenReader.Default.Announce("Готово");
                    return;
                }
            }
            else if (link.State is "login_required" or "auth_required")
                review = workspace.Banks.Current?.Banks.Single(x => x.Bank.ProviderId == providerId);
            else
                review = null;
        }
        catch (Exception)
        {
            if (!Active(entry))
                return;
            error = "Результат пока неизвестен.";
        }
        finally
        {
            if (Active(entry))
            {
                busy = false;
                Render();
            }
        }
    }

    private async Task CancelLoginAsync()
    {
        try { await login.SendControlAsync(workspace, "cancel"); }
        catch (Exception) { /* Отмена очищает локальный экран даже при обрыве. */ }
        login.Clear();
        review = null;
        _ = LoadAsync();
    }

    /// <summary>Открывает чат сразу, не ожидая записи решения о пропуске.</summary>
    private void Exit(bool dismiss)
    {
        if (workspace.Gate != WorkspaceGate.BankPrompt)
            return;
        string? subject = owner;
        ClearSensitive();
        if (dismiss && subject != null)
            _ = DismissAsync(subject, workspace.CeremonyToken);
        workspace.Gate = WorkspaceGate.Ready;
        workspace.Notify();
    }

    /// <summary>Оставляет отложенную синхронизацию координатору при недоступности сети.</summary>
    private async Task DismissAsync(string subject, CancellationToken token)
    {
        try { await workspace.Banks.DismissAsync(subject, token); }
        catch (Exception) { /* Ошибка записи не должна блокировать чат. */ }
    }

    /// <summary>Сбрасывает выбор, вход, токен и устаревшие обработчики при выходе или блокировке.</summary>
    public void ClearSensitive()
    {
        generation++;
        read?.Cancel();
        read = null;
        login.Clear();
        if (owner != null)
            workspace.Banks.ExitEntry();
        owner = null;
        checkedPrompt = busy = adding = replacing = confirmingReplace = false;
        review = pendingRemove = null;
        error = notice = null;
        stack.Clear();
        _ = workspace.Banks.ClearSensitiveStateAsync();
    }
}
