using FinanceAI.Core.Account;

namespace FinanceAI.Features.Account;

/// <summary>Показывает выбор банка и подтверждение изменения списка без банковских секретов.</summary>
internal sealed class BankView : ContentView
{
    private const string Privacy = "Finance AI не собирает и не хранит банковские пароли, коды из СМС, " +
        "файлы cookie и данные банковских сессий. Входи в банк только на сайте или в приложении банка.";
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

    /// <summary>Использует прокрутку родительского экрана.</summary>
    public BankView(AccountWorkspace workspace, bool settingsMode = false)
    {
        this.workspace = workspace;
        this.settingsMode = settingsMode;
        Content = stack;
        workspace.Lock.RegisterClear(ClearSensitive);
    }

    /// <summary>Начинает одну проверку при входе или открытии раздела.</summary>
    public void Open()
    {
        if (owner != null && owner == workspace.Profile?.Subject) return;
        ClearSensitive();
        owner = workspace.Profile?.Subject;
        if (owner == null)
        {
            if (!settingsMode) Exit(false);
            else stack.Add(AccountChrome.Text("Загружаем банки…", 16, "Muted"));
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
            error = "Не удалось загрузить банки.";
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

    /// <summary>Отображает проверку, выбор, подтверждение или восстановление после ошибки.</summary>
    private void Render(BankConnection? focus = null)
    {
        stack.Clear();
        if (error != null)
        {
            stack.Add(AccountChrome.Text(error, 16, "Ink"));
            if (!settingsMode) AddExit();
            AddAction("Повторить", () => _ = LoadAsync());
            return;
        }
        var current = workspace.Banks.Current;
        if (read != null || current == null)
        {
            stack.Add(AccountChrome.Text(settingsMode ? "Загружаем банки…" : "Проверяем подключения…", 16, "Muted"));
            if (!settingsMode) AddExit();
            return;
        }
        if (busy)
        {
            stack.Add(AccountChrome.Text(review?.Connected == true ? "Удаляем банк…" : "Сохраняем выбор…", 16, "Muted"));
            if (!settingsMode) AddExit();
            return;
        }
        if (review is { } selected)
        {
            if (selected.Connected)
            {
                stack.Add(AccountChrome.Title("Удалить банк из списка?"));
                stack.Add(AccountChrome.Text(selected.Bank.Name, 16, "Ink"));
                FocusAfterLayout(AddAction("Отмена", CancelReview));
                AddAction("Удалить", () => _ = SaveAsync(selected));
                return;
            }
            stack.Add(AccountChrome.Title($"Сохранить выбор банка «{selected.Bank.Name}»?"));
            AddPrivacy();
            AddAction("Сохранить", () => _ = SaveAsync(selected), true);
            AddAction("Назад", CancelReview);
            if (!settingsMode) AddExit();
            return;
        }

        if (settingsMode)
        {
            if (notice != null) stack.Add(AccountChrome.Text(notice, 16, "Ink"));
            if (!current.Banks.Any(x => x.Connected))
                stack.Add(AccountChrome.Text("Пока нет сохранённых банков.", 16, "Muted"));
            foreach (var saved in current.Banks.Where(x => x.Connected))
            {
                stack.Add(AccountChrome.Text(saved.Bank.Name, 16, "Ink"));
                var remove = AddAction("Удалить", () => Select(saved));
                SemanticProperties.SetDescription(remove, $"Удалить банк «{saved.Bank.Name}» из списка");
                if (focus == saved) FocusAfterLayout(remove);
            }
            bool full = current.Banks.All(x => x.Connected);
            stack.Add(AccountChrome.Text(full ? "Все банки уже добавлены." : "Добавить банк", 16, "Ink"));
        }
        else
        {
            stack.Add(AccountChrome.Title("Выбери первый банк"));
            stack.Add(AccountChrome.Text("Добавить банк позже можно в разделе «Настройки» → «Банки».", 16, "Muted"));
            AddPrivacy();
            AddExit();
        }
        foreach (var bank in current.Banks.Where(x => !x.Connected))
        {
            var button = AddAction(bank.Bank.Name, () => Select(bank));
            SemanticProperties.SetHint(button, "Проверить выбор банка");
            if (focus == bank) FocusAfterLayout(button);
        }
    }

    /// <summary>Объясняет границы сохраняемых данных.</summary>
    private void AddPrivacy()
    {
        stack.Add(AccountChrome.Text("Сохраняется только выбор банка.", 16, "Ink"));
        stack.Add(AccountChrome.Text(Privacy, 16, "Muted"));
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
            if (Active(entry) && button.Parent == stack) action();
        };
        stack.Add(button);
        return button;
    }

    /// <summary>Переносит фокус после подключения кнопки к окну.</summary>
    private void FocusAfterLayout(Button button) => Dispatcher.Dispatch(() =>
    {
        if (button.Parent == stack) button.Focus();
    });

    /// <summary>Оставляет выход доступным во время запроса.</summary>
    private void AddExit() => AddAction(!checkedPrompt || busy || error != null ? "Перейти в чат" : "Пропустить",
        () => Exit(checkedPrompt));

    /// <summary>Открывает подтверждение без записи.</summary>
    private void Select(BankConnection bank)
    {
        review = bank;
        Render();
    }

    /// <summary>Возвращает фокус на выбранный банк.</summary>
    private void CancelReview()
    {
        var previous = review;
        review = null;
        Render(previous);
    }

    /// <summary>Обрабатывает системный возврат до родительской навигации.</summary>
    public bool HandleBack()
    {
        if (review != null && !busy && error == null) CancelReview();
        else if (!settingsMode) Exit(checkedPrompt);
        else return false;
        return true;
    }

    /// <summary>Отправляет подтверждённое изменение один раз и проверяет обновлённый список.</summary>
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
                SemanticScreenReader.Default.Announce("Банк сохранён");
                return;
            }
            if (selected.Connected) await workspace.Banks.RemoveAsync(owner, id, token);
            else await workspace.Banks.AddAsync(owner, id, token);
            if (!Active(entry)) return;
            if (workspace.Banks.Current?.Banks.Any(x => x.Bank.ProviderId == id && x.Connected != selected.Connected) != true)
                throw new InvalidDataException();
            notice = selected.Connected ? "Банк удалён из списка" : "Банк сохранён";
        }
        catch (Exception)
        {
            if (!Active(entry)) return;
            error = "Результат пока неизвестен. Обнови список банков.";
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

    /// <summary>Открывает чат сразу, не ожидая записи решения о пропуске.</summary>
    private void Exit(bool dismiss)
    {
        if (workspace.Gate != WorkspaceGate.BankPrompt) return;
        string? subject = owner;
        ClearSensitive();
        if (dismiss && subject != null) _ = DismissAsync(subject, workspace.CeremonyToken);
        workspace.Gate = WorkspaceGate.Ready;
        workspace.Notify();
    }

    /// <summary>Оставляет отложенную синхронизацию координатору при недоступности сети.</summary>
    private async Task DismissAsync(string subject, CancellationToken token)
    {
        try { await workspace.Banks.DismissAsync(subject, token); }
        catch (Exception) { /* Ошибка записи не должна блокировать чат. */ }
    }

    /// <summary>Сбрасывает выбор, подтверждение и устаревшие обработчики при выходе или блокировке.</summary>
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
