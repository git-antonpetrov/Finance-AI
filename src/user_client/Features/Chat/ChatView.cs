using FinanceAI.Core.Analytics;
using FinanceAI.Core.Chat;
using FinanceAI.Features.Account;
using FinanceAI.Features.Analytics;

namespace FinanceAI.Features.Chat;

/// <summary>Показывает список диалогов, переписку, решения и встроенные карточки.</summary>
internal sealed class ChatView : Grid
{
    private readonly ChatCoordinator chat;
    private readonly AccountWorkspace workspace;
    private readonly VerticalStackLayout dialogs = new() { Spacing = 8, Padding = 12 };
    private readonly VerticalStackLayout thread = new() { Spacing = 12, Padding = 12 };
    private readonly ScrollView dialogScroll;
    private readonly ScrollView threadScroll;
    private readonly Editor composer = new()
    {
        Placeholder = "Сообщение",
        AutoSize = EditorAutoSizeOption.TextChanges,
        MinimumHeightRequest = 52,
        FontSize = 16
    };
    private readonly Label banner = AccountChrome.Text("", 16, "Ink");
    private bool showingThread;

    public ChatView(ChatCoordinator chat, AccountWorkspace workspace)
    {
        this.chat = chat;
        this.workspace = workspace;
        dialogScroll = new ScrollView { Content = dialogs };
        threadScroll = new ScrollView { Content = thread };
        AccountChrome.Theme(composer, Editor.TextColorProperty, "Ink");
        AccountChrome.Theme(composer, Editor.PlaceholderColorProperty, "Muted");
        SemanticProperties.SetDescription(composer, "Текст сообщения");
        chat.Changed += Render;
        SizeChanged += (_, _) => Arrange();
        workspace.Lock.RegisterClear(ClearSensitive);
        Render();
    }

    /// <summary>Стирает черновик сообщения и возвращает список диалогов.</summary>
    public void ClearSensitive()
    {
        composer.Text = "";
        showingThread = false;
        banner.Text = "";
    }

    public async Task ActivateAsync()
    {
        if (workspace.Profile?.Subject is not { } subject)
            return;
        try { await chat.OpenAsync(subject, CancellationToken.None); }
        catch (Exception error) { ShowError(error); }
        Render();
    }

    public void Render()
    {
        dialogs.Clear();
        thread.Clear();
        dialogs.Add(AccountChrome.Title("Чат"));
        if (chat.Offline || !string.IsNullOrEmpty(chat.Banner) || !string.IsNullOrEmpty(banner.Text))
        {
            if (string.IsNullOrEmpty(banner.Text))
                banner.Text = chat.Banner ?? "Нет соединения. Состояние сохранено.";
            dialogs.Add(banner);
            var retry = AccountChrome.Action("Повторить проверку");
            retry.Clicked += (_, _) => Run(() => chat.RecheckAsync(CancellationToken.None));
            dialogs.Add(retry);
        }
        if (chat.PendingMessage)
        {
            var replay = AccountChrome.Action("Повторить отправку сообщения", true);
            SemanticProperties.SetDescription(replay, "Повторить исходный запрос с тем же идентификатором");
            replay.Clicked += (_, _) => Run(() => chat.ReplayPendingMessageAsync(CancellationToken.None));
            dialogs.Add(replay);
        }
        if (chat.Unresolved.Count > 0)
            dialogs.Add(AccountChrome.Text("Требуют проверки: " + chat.Unresolved.Count, 16, "Ink"));
        var create = AccountChrome.Action("Новый диалог", true);
        create.Clicked += (_, _) => Run(async () =>
        {
            await chat.CreateAndOpenAsync(CancellationToken.None);
            showingThread = true;
        });
        dialogs.Add(create);
        if (chat.Dialogs.Count == 0)
            dialogs.Add(AccountChrome.Text("Диалогов пока нет. Напиши первое сообщение помощнику.", 16, "Muted"));
        foreach (var item in chat.Dialogs)
        {
            var button = AccountChrome.Action(string.IsNullOrWhiteSpace(item.Preview) ? "Диалог" : item.Preview,
                chat.ThreadId == item.ThreadId);
            button.Clicked += (_, _) => Run(async () =>
            {
                await chat.OpenThreadAsync(item.ThreadId, CancellationToken.None);
                showingThread = true;
            });
            dialogs.Add(button);
        }
        if (chat.DialogCursor != null)
        {
            var more = AccountChrome.Action("Показать ещё диалоги");
            more.Clicked += (_, _) => Run(() => chat.LoadMoreDialogsAsync(CancellationToken.None));
            dialogs.Add(more);
        }

        thread.Add(AccountChrome.Title("Переписка"));
        if (chat.HistoryCursor != null)
        {
            var older = AccountChrome.Action("Более ранние сообщения");
            older.Clicked += (_, _) => Run(() => chat.LoadMoreHistoryAsync(CancellationToken.None));
            thread.Add(older);
        }
        if (chat.ThreadId == null)
            thread.Add(AccountChrome.Text("Выбери диалог или создай новый.", 16, "Muted"));
        foreach (var message in chat.History.AsEnumerable().Reverse())
            thread.Add(MessageBlock(message));
        if (chat.ActiveTask is { Status: "queued" })
        {
            var cancel = AccountChrome.Action("Отменить задачу");
            cancel.Clicked += (_, _) => Run(() => chat.CancelActiveAsync(CancellationToken.None));
            thread.Add(cancel);
        }
        if (chat.Polling)
            thread.Add(AccountChrome.Text("Ожидаем ответ помощника…", 16, "Muted"));
        thread.Add(composer);
        var send = AccountChrome.Action("Отправить сообщение", true);
        send.Clicked += (_, _) => Run(async () =>
        {
            string text = composer.Text ?? "";
            if (!ChatRules.IsMessage(text))
            {
                banner.Text = "Сообщение пустое или длиннее 8192 символов. Текст не обрезан.";
                return;
            }
            await chat.SendAsync(text, CancellationToken.None);
            composer.Text = "";
        });
        thread.Add(send);
        Arrange();
    }

    private View MessageBlock(ChatMessage message)
    {
        var stack = new VerticalStackLayout { Spacing = 8 };
        stack.Add(AccountChrome.Text(message.Role == "user" ? "Ты" : "Помощник", 14, "Muted"));
        var text = AccountChrome.Text(message.Text, 16, "Ink");
        text.LineBreakMode = LineBreakMode.WordWrap;
        stack.Add(text);
        if (chat.VisibleDecision(message) is { } decision)
            stack.Add(DecisionCard(decision));
        var layout = ChatLayout.For(Width, DeviceInfo.Idiom == DeviceIdiom.Phone, DeviceInfo.Idiom == DeviceIdiom.Desktop);
        foreach (var card in message.Cards)
            stack.Add(CardPanel.Build(card, layout.InlineChartHeight, null, null));
        return AccountChrome.Panel(stack);
    }

    private View DecisionCard(DecisionRecord decision)
    {
        var stack = new VerticalStackLayout { Spacing = 6 };
        stack.Add(AccountChrome.Text("Операция требует решения", 16, "Ink"));
        stack.Add(Term("Действие", decision.Terms.Action));
        stack.Add(Term("Получатель", decision.Terms.Recipient));
        stack.Add(Term("Сумма", FormatAmount(decision.Terms.Amount, decision.Terms.Currency)));
        stack.Add(Term("Валюта", decision.Terms.Currency));
        stack.Add(Term("Комиссия", FormatAmount(decision.Terms.Fee, decision.Terms.Currency)));
        stack.Add(Term("Условия", decision.Terms.Conditions));
        stack.Add(Term("Риск", decision.Terms.Risk));
        stack.Add(AccountChrome.Text("Срок: " + ValueFormatter.Stamp(decision.ExpiresAt), 14, "Muted"));
        if (decision.State is "unknown" or "submitted" || chat.DecisionsBlocked)
        {
            stack.Add(AccountChrome.Text(chat.DecisionsBlocked && decision.State == "open"
                ? "Не удалось проверить статус операций."
                : ChatCoordinator.UnknownOutcomeText, 16, "Ink"));
            var recheck = AccountChrome.Action("Повторить проверку", true);
            recheck.Clicked += (_, _) => Run(() => chat.RecheckAsync(CancellationToken.None));
            stack.Add(recheck);
            return stack;
        }
        if (decision.State == "open")
        {
            if (!decision.Terms.MonetaryComplete)
                stack.Add(AccountChrome.Text("Подтверждение недоступно: в проекте нет полных условий операции.", 16, "Ink"));
            else
            {
                var approve = AccountChrome.Action("Подтвердить операцию", true);
                var reject = AccountChrome.Action("Отклонить операцию");
                approve.Clicked += (_, _) => Run(() => Decide(decision, true));
                reject.Clicked += (_, _) => Run(() => Decide(decision, false));
                stack.Add(approve);
                stack.Add(reject);
            }
        }
        if (decision.Outcome is { } outcome)
            stack.Add(AccountChrome.Text(outcome.Status + ": " + outcome.Text, 16, "Ink"));
        return stack;
    }

    private async Task Decide(DecisionRecord decision, bool approved)
    {
        try { await chat.DecideAsync(decision, approved, CancellationToken.None); }
        catch (ChatFault fault) { banner.Text = fault.Message; }
    }

    private async void Run(Func<Task> action)
    {
        try
        {
            await action();
            Render();
        }
        catch (Exception error)
        {
            ShowError(error);
            Render();
        }
    }

    private void ShowError(Exception error) =>
        banner.Text = error is ChatFault fault ? fault.Message :
            "Не удалось выполнить действие. Повтори позже.";

    private static Label Term(string label, string? value) =>
        AccountChrome.Text(label + ": " + (string.IsNullOrWhiteSpace(value) ? "не указано" : value), 16, "Ink");

    private static string? FormatAmount(string? amount, string? currency) =>
        amount == null ? null : ValueFormatter.IsAmount(amount) ? ValueFormatter.Amount(amount, currency) : amount;

    private void Arrange()
    {
        var layout = ChatLayout.For(Width, DeviceInfo.Idiom == DeviceIdiom.Phone, DeviceInfo.Idiom == DeviceIdiom.Desktop);
        Children.Clear();
        ColumnDefinitions.Clear();
        if (layout.MasterDetail)
        {
            ColumnDefinitions.Add(new(280));
            ColumnDefinitions.Add(new(GridLength.Star));
            Grid.SetColumn(dialogScroll, 0);
            Grid.SetColumn(threadScroll, 1);
            Children.Add(dialogScroll);
            Children.Add(threadScroll);
        }
        else if (!showingThread || chat.ThreadId == null)
            Children.Add(dialogScroll);
        else
        {
            var back = AccountChrome.Action("К диалогам");
            back.Clicked += (_, _) =>
            {
                showingThread = false;
                Render();
            };
            if (thread.Children.FirstOrDefault() is not Button)
                thread.Insert(0, back);
            Children.Add(threadScroll);
        }
    }
}
