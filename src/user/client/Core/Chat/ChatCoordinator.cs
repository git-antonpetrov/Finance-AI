using FinanceAI.Core.Analytics;
using FinanceAI.Core.Transport;

namespace FinanceAI.Core.Chat;

/// <summary>Держит состояние чата, сверку решений и опрос квитанций текущего владельца.</summary>
public sealed class ChatCoordinator(ChatClient client, DecisionJournal decisions, RequestJournal messages)
{
    public string? Subject { get; private set; }
    public List<DialogPreview> Dialogs { get; } = [];
    public List<ChatMessage> History { get; } = [];
    public List<DecisionRecord> Unresolved { get; } = [];
    public Guid? ThreadId { get; private set; }
    public string? DialogCursor { get; private set; }
    public string? HistoryCursor { get; private set; }
    public TaskReceipt? ActiveReceipt { get; set; }
    public TaskSnapshot? ActiveTask { get; private set; }
    public bool Offline { get; private set; }
    public bool DecisionsBlocked { get; private set; }
    public string? Banner { get; private set; }
    public string? Composer { get; set; }
    public bool Polling { get; private set; }
    public bool PendingMessage { get; private set; }

    public event Action? Changed;

    /// <summary>Открывает контекст владельца и загружает диалоги вместе со всеми нерешёнными операциями.</summary>
    public async Task OpenAsync(string subject, CancellationToken cancellation)
    {
        if (Subject != null && Subject != subject)
            await SignOutAsync();
        await decisions.BindAsync(subject);
        Subject = subject;
        await ReloadDialogsAsync(cancellation);
        await ReloadUnresolvedAsync(cancellation);
        PendingMessage = await messages.PendingAsync(subject) != null;
        if (PendingMessage)
            Banner = "Есть неотправленное сообщение. Повтор использует исходный запрос.";
        if (await decisions.PendingAsync(subject) != null)
            Banner = "Решение уже отправлено. Доступна только проверка статуса.";
        Notify();
    }

    /// <summary>Очищает локальный контекст при блокировке, сохраняя журнал решения того же владельца.</summary>
    public void Reset()
    {
        Subject = null;
        Dialogs.Clear();
        History.Clear();
        Unresolved.Clear();
        ThreadId = null;
        DialogCursor = null;
        HistoryCursor = null;
        ActiveReceipt = null;
        ActiveTask = null;
        Offline = false;
        DecisionsBlocked = false;
        Banner = null;
        Composer = null;
        Polling = false;
        PendingMessage = false;
        Notify();
    }

    /// <summary>Снимает журнал решения при выходе или смене владельца.</summary>
    public async Task SignOutAsync()
    {
        Reset();
        await decisions.ClearAsync();
    }

    /// <summary>Загружает первую страницу диалогов. При устаревшем курсоре начинает обход заново.</summary>
    public async Task ReloadDialogsAsync(CancellationToken cancellation)
    {
        Dialogs.Clear();
        DialogCursor = null;
        await LoadDialogsAsync(null, cancellation, true);
    }

    /// <summary>Догружает следующую страницу диалогов.</summary>
    public Task LoadMoreDialogsAsync(CancellationToken cancellation) =>
        DialogCursor == null ? Task.CompletedTask : LoadDialogsAsync(DialogCursor, cancellation, false);

    /// <summary>Открывает диалог и читает историю. Устаревший курсор вызывает чистую перезагрузку.</summary>
    public async Task OpenThreadAsync(Guid threadId, CancellationToken cancellation)
    {
        ThreadId = threadId;
        History.Clear();
        HistoryCursor = null;
        await LoadHistoryAsync(null, cancellation, true);
    }

    /// <summary>Догружает более ранние сообщения.</summary>
    public Task LoadMoreHistoryAsync(CancellationToken cancellation) =>
        HistoryCursor == null || ThreadId == null ? Task.CompletedTask : LoadHistoryAsync(HistoryCursor, cancellation, false);

    /// <summary>Создаёт диалог и открывает его.</summary>
    public async Task CreateAndOpenAsync(CancellationToken cancellation)
    {
        Guid thread = await GuardAsync(() => client.CreateDialogAsync(cancellation), cancellation);
        await ReloadDialogsAsync(cancellation);
        await OpenThreadAsync(thread, cancellation);
    }

    /// <summary>Отправляет сообщение, опрашивает квитанцию и перечитывает историю.</summary>
    public async Task SendAsync(string text, CancellationToken cancellation)
    {
        if (Subject == null)
            throw new InvalidOperationException("Login required.");
        if (ThreadId == null)
            await CreateAndOpenAsync(cancellation);
        Guid thread = ThreadId ?? throw new InvalidOperationException();
        Composer = text;
        TaskReceipt receipt;
        try
        {
            receipt = await GuardAsync(() => client.SendMessageAsync(Subject, thread, text, cancellation), cancellation);
        }
        catch
        {
            PendingMessage = await messages.PendingAsync(Subject) != null;
            Notify();
            throw;
        }
        PendingMessage = false;
        Composer = null;
        ActiveReceipt = receipt;
        await PollAsync(receipt.TaskId, cancellation);
        await OpenThreadAsync(thread, cancellation);
        await ReloadDialogsAsync(cancellation);
        await ReloadUnresolvedAsync(cancellation);
    }

    /// <summary>Повторяет незавершённую отправку сообщения тем же запросом.</summary>
    public async Task ReplayPendingMessageAsync(CancellationToken cancellation)
    {
        if (Subject == null)
            return;
        if (await messages.PendingAsync(Subject) is not { } pending)
            return;
        var receipt = await GuardAsync(() => client.ReplayMessageAsync(Subject, pending, cancellation), cancellation);
        PendingMessage = false;
        ActiveReceipt = receipt;
        await PollAsync(receipt.TaskId, cancellation);
        if (ThreadId is { } thread)
            await OpenThreadAsync(thread, cancellation);
        await ReloadUnresolvedAsync(cancellation);
    }

    /// <summary>Отменяет задачу в очереди и перечитывает статус.</summary>
    public async Task CancelActiveAsync(CancellationToken cancellation)
    {
        if (ActiveReceipt == null)
            return;
        ActiveTask = await GuardAsync(() => client.CancelTaskAsync(ActiveReceipt.TaskId, cancellation), cancellation);
        if (ActiveTask.Status is "queued" or "running")
            await PollAsync(ActiveReceipt.TaskId, cancellation);
        Notify();
    }

    /// <summary>Загружает все страницы нерешённых операций. При 503 блокирует решения.</summary>
    public async Task ReloadUnresolvedAsync(CancellationToken cancellation)
    {
        try
        {
            Unresolved.Clear();
            string? cursor = null;
            do
            {
                var page = await LoadDecisionsPageAsync(cursor, cancellation);
                Unresolved.AddRange(page.Items);
                cursor = page.NextCursor;
            } while (cursor != null);
            DecisionsBlocked = false;
            if (Banner == "Не удалось проверить статус операций.")
                Banner = Offline ? Banner : null;
            if (Unresolved.Any(item => item.State is "unknown" or "submitted"))
            {
                DecisionsBlocked = true;
                Banner = UnknownOutcomeText;
            }
            if (Subject != null && await decisions.PendingAsync(Subject) is { } pending)
                await ReconcileDecisionAsync(pending, cancellation);
        }
        catch (ChatFault fault) when (fault.ReconciliationUnavailable || fault.Status == 0)
        {
            DecisionsBlocked = true;
            Offline = fault.Status == 0;
            Banner = "Не удалось проверить статус операций.";
        }
        Notify();
    }

    /// <summary>Отправляет явное подтверждение или отказ один раз.</summary>
    public async Task DecideAsync(DecisionRecord decision, bool approved, CancellationToken cancellation)
    {
        if (Subject == null)
            throw new InvalidOperationException("Login required.");
        if (DecisionsBlocked)
            throw new ChatFault(503, "unavailable");
        if (decision.State != "open")
            throw new ChatFault(409, "decision_conflict");
        if (approved && !decision.Terms.MonetaryComplete)
            throw new ChatFault(409, "incomplete_terms");
        var entry = await decisions.RecordAsync(Subject, decision.ThreadId, decision.OperationId, decision.DraftHash,
            approved);
        try
        {
            var receipt = await client.DecideAsync(decision.ThreadId, decision.OperationId, decision.DraftHash, approved,
                entry.RequestId, cancellation);
            ActiveReceipt = receipt;
            await PollAsync(receipt.TaskId, cancellation);
            await decisions.ClearAsync(entry.RequestId);
        }
        catch (ChatFault fault) when (fault.Status is 0 or 503)
        {
            DecisionsBlocked = true;
            Banner = "Финансовый исход операции неизвестен. Повторная отправка решения недоступна.";
            Notify();
            return;
        }
        catch (ChatFault fault) when (IsDefinitiveRejection(fault))
        {
            await decisions.ClearAsync(entry.RequestId);
            Banner = fault.Message;
            DecisionsBlocked = false;
            await ReloadUnresolvedAsync(cancellation);
            throw;
        }
        await ReloadUnresolvedAsync(cancellation);
        if (ThreadId is { } thread)
            await OpenThreadAsync(thread, cancellation);
    }

    /// <summary>Повторно сверяет неизвестный исход без новой отправки решения.</summary>
    public async Task RecheckAsync(CancellationToken cancellation)
    {
        await ReloadUnresolvedAsync(cancellation);
        if (Subject != null && await decisions.PendingAsync(Subject) is { } pending)
            await ReconcileDecisionAsync(pending, cancellation);
        if (ActiveReceipt != null)
            ActiveTask = await GuardAsync(() => client.ReadTaskAsync(ActiveReceipt.TaskId, cancellation), cancellation);
        if (ThreadId is { } thread)
            await OpenThreadAsync(thread, cancellation);
        Notify();
    }

    /// <summary>Возвращает решение для карточки: сначала сверка, затем история.</summary>
    public DecisionRecord? VisibleDecision(ChatMessage message)
    {
        if (message.Decision == null)
            return null;
        return Unresolved.FirstOrDefault(item => item.RevisionKey == message.Decision.RevisionKey) ?? message.Decision;
    }

    /// <summary>Текст неизвестного финансового исхода.</summary>
    public static string UnknownOutcomeText =>
        "Финансовый исход операции неизвестен. Повторная отправка недоступна. Повтори проверку статуса.";

    private async Task LoadDialogsAsync(string? cursor, CancellationToken cancellation, bool restart)
    {
        try
        {
            var page = await client.ListDialogsAsync(ChatClient.DefaultLimit, cursor, cancellation);
            if (restart)
                Dialogs.Clear();
            Dialogs.AddRange(page.Items);
            DialogCursor = page.NextCursor;
            Offline = false;
        }
        catch (ChatFault fault) when (fault.CursorStale)
        {
            Dialogs.Clear();
            DialogCursor = null;
            var page = await client.ListDialogsAsync(ChatClient.DefaultLimit, null, cancellation);
            Dialogs.AddRange(page.Items);
            DialogCursor = page.NextCursor;
        }
        catch (ChatFault fault) when (fault.Status == 0)
        {
            Offline = true;
            Banner = fault.Message;
        }
        Notify();
    }

    private async Task LoadHistoryAsync(string? cursor, CancellationToken cancellation, bool restart)
    {
        if (ThreadId == null)
            return;
        try
        {
            var page = await client.HistoryAsync(ThreadId.Value, ChatClient.DefaultLimit, cursor, cancellation);
            if (restart)
                History.Clear();
            History.AddRange(page.Items);
            HistoryCursor = page.NextCursor;
            Offline = false;
        }
        catch (ChatFault fault) when (fault.CursorStale)
        {
            History.Clear();
            HistoryCursor = null;
            var page = await client.HistoryAsync(ThreadId.Value, ChatClient.DefaultLimit, null, cancellation);
            History.AddRange(page.Items);
            HistoryCursor = page.NextCursor;
        }
        catch (ChatFault fault) when (fault.Status == 0)
        {
            Offline = true;
            Banner = fault.Message;
        }
        Notify();
    }

    private async Task<CursorPage<DecisionRecord>> LoadDecisionsPageAsync(string? cursor,
        CancellationToken cancellation)
    {
        try
        {
            return await client.UnresolvedAsync(ChatClient.DefaultLimit, cursor, cancellation);
        }
        catch (ChatFault fault) when (fault.CursorStale)
        {
            Unresolved.Clear();
            return await client.UnresolvedAsync(ChatClient.DefaultLimit, null, cancellation);
        }
    }

    private async Task PollAsync(Guid taskId, CancellationToken cancellation)
    {
        Polling = true;
        Notify();
        try
        {
            for (int i = 0; i < 40; i++)
            {
                ActiveTask = await client.ReadTaskAsync(taskId, cancellation);
                if (ActiveTask.Status is "succeeded" or "failed" or "cancelled" or "interrupted")
                    return;
                await Task.Delay(50, cancellation);
            }
        }
        finally
        {
            Polling = false;
            Notify();
        }
    }

    private async Task ReconcileDecisionAsync(DecisionJournal.Entry pending, CancellationToken cancellation)
    {
        var match = Unresolved.FirstOrDefault(item =>
            item.ThreadId == pending.ThreadId && item.OperationId == pending.OperationId &&
            item.DraftHash == pending.DraftHash);
        if (match == null)
        {
            var historical = await FindHistoryDecisionAsync(pending, cancellation);
            if (historical == null || historical.State is "open" or "submitted" or "unknown")
            {
                DecisionsBlocked = true;
                Banner = UnknownOutcomeText;
                return;
            }
            await decisions.ClearAsync(pending.RequestId);
            if (Banner?.Contains("неизвестен", StringComparison.Ordinal) == true)
                Banner = null;
            return;
        }
        if (match.State is "unknown" or "submitted")
        {
            DecisionsBlocked = true;
            Banner = UnknownOutcomeText;
            if (match.TaskId is { } task)
                ActiveTask = await client.ReadTaskAsync(task, cancellation);
        }
        else if (match.State == "open")
        {
            // Потерянный ответ не открывает повторное подтверждение, даже если выборка ещё показывает open.
            DecisionsBlocked = true;
            Banner = UnknownOutcomeText;
        }
    }

    private async Task<DecisionRecord?> FindHistoryDecisionAsync(DecisionJournal.Entry pending,
        CancellationToken cancellation)
    {
        string? cursor = null;
        do
        {
            CursorPage<ChatMessage> page;
            try
            {
                page = await client.HistoryAsync(pending.ThreadId, ChatClient.DefaultLimit, cursor, cancellation);
            }
            catch (ChatFault fault) when (fault.CursorStale)
            {
                cursor = null;
                page = await client.HistoryAsync(pending.ThreadId, ChatClient.DefaultLimit, null, cancellation);
            }
            foreach (var message in page.Items)
            {
                if (message.Decision is { } decision &&
                    decision.DraftHash == pending.DraftHash &&
                    decision.RequestId == pending.RequestId)
                    return decision;
            }
            cursor = page.NextCursor;
        } while (cursor != null);
        return null;
    }

    private static bool IsDefinitiveRejection(ChatFault fault) =>
        fault.Status is 404 or 422 ||
        fault.Status == 409 && fault.Detail is "incomplete_terms" or "decision_conflict";

    private async Task<T> GuardAsync<T>(Func<Task<T>> action, CancellationToken cancellation)
    {
        try
        {
            var result = await action();
            Offline = false;
            return result;
        }
        catch (ChatFault fault) when (fault.Status == 0)
        {
            Offline = true;
            Banner = fault.Message;
            Notify();
            throw;
        }
    }

    private void Notify() => Changed?.Invoke();
}
