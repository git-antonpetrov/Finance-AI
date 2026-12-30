using FinanceAI.Core.Analytics;
using FinanceAI.Core.Chat;
using FinanceAI.Features.Account;

namespace FinanceAI.Features.Analytics;

/// <summary>Показывает ленту аналитики, фильтры и подробности выбранной карточки.</summary>
internal sealed class AnalyticsView : Grid
{
    private readonly AnalyticsCoordinator analytics;
    private readonly VerticalStackLayout feed = new() { Spacing = 12, Padding = 12 };
    private readonly VerticalStackLayout detail = new() { Spacing = 12, Padding = 12 };
    private readonly ScrollView feedScroll;
    private readonly ScrollView detailScroll;
    private readonly Entry currency = AccountChrome.Field("Валюта, например RUB");
    private readonly Entry domain = AccountChrome.Field("Источник, например bank");
    private readonly Entry fromAt = AccountChrome.Field("Начало периода, UTC");
    private readonly Entry toAt = AccountChrome.Field("Конец периода, UTC");

    public AnalyticsView(AnalyticsCoordinator analytics)
    {
        this.analytics = analytics;
        feedScroll = new ScrollView { Content = feed };
        detailScroll = new ScrollView { Content = detail };
        analytics.Changed += Render;
        SizeChanged += (_, _) => Arrange();
        Render();
    }

    /// <summary>Стирает поля фильтров после блокировки или выхода.</summary>
    public void ClearSensitive()
    {
        currency.Text = "";
        domain.Text = "";
        fromAt.Text = "";
        toAt.Text = "";
        analytics.FilterError = null;
    }

    public async Task ActivateAsync()
    {
        try { await analytics.ReloadAsync(CancellationToken.None); }
        catch (Exception error) { analytics.FilterError = Safe(error); }
        Render();
    }

    public void Render()
    {
        feed.Clear();
        detail.Clear();
        feed.Add(AccountChrome.Title("Аналитика"));
        if (analytics.Offline || !string.IsNullOrEmpty(analytics.Banner))
        {
            feed.Add(AccountChrome.Text(analytics.Banner ?? "Нет соединения. Состояние сохранено.", 16, "Ink"));
            var retry = AccountChrome.Action("Повторить проверку");
            retry.Clicked += (_, _) => Run(() => analytics.ReloadAsync(CancellationToken.None));
            feed.Add(retry);
        }
        if (!string.IsNullOrEmpty(analytics.FilterError))
            feed.Add(AccountChrome.Text(analytics.FilterError, 16, "Ink"));
        feed.Add(currency);
        feed.Add(domain);
        feed.Add(fromAt);
        feed.Add(toAt);
        var apply = AccountChrome.Action("Применить фильтры", true);
        apply.Clicked += (_, _) => Run(ApplyFiltersAsync);
        feed.Add(apply);
        if (analytics.Loading)
            feed.Add(AccountChrome.Text("Загружаем отчёты…", 16, "Muted"));
        else if (analytics.Visible.Length == 0)
            feed.Add(AccountChrome.Text("За выбранный период отчётов нет. Измени фильтры или дождись новой сводки.", 16, "Muted"));

        var layout = AnalyticsLayout.For(Width, DeviceInfo.Idiom == DeviceIdiom.Phone,
            DeviceInfo.Idiom == DeviceIdiom.Desktop);
        var grid = new Grid { ColumnSpacing = 12, RowSpacing = 12 };
        for (int i = 0; i < layout.Columns; i++)
            grid.ColumnDefinitions.Add(new(GridLength.Star));
        int index = 0;
        foreach (var card in analytics.Visible)
        {
            int row = index / layout.Columns;
            int column = index % layout.Columns;
            while (grid.RowDefinitions.Count <= row)
                grid.RowDefinitions.Add(new(GridLength.Auto));
            var panel = CardPanel.Build(card, layout.ChartHeight, analytics.Selected?.CardId == card.CardId ? analytics.Chart : null,
                selected =>
                {
                    analytics.Select(selected);
                    Render();
                });
            grid.Add(panel, column, row);
            index++;
        }
        feed.Add(grid);
        if (analytics.Cursor != null)
        {
            var more = AccountChrome.Action("Показать ещё отчёты");
            more.Clicked += (_, _) => Run(() => analytics.LoadMoreAsync(CancellationToken.None));
            feed.Add(more);
        }

        detail.Add(AccountChrome.Title("Отчёт"));
        if (analytics.Selected == null)
            detail.Add(AccountChrome.Text("Выбери карточку, чтобы открыть суммы, источники и график.", 16, "Muted"));
        else
        {
            if (analytics.Selected.ThreadId != Guid.Empty)
            {
                var drill = AccountChrome.Action("Карточки этого диалога");
                drill.Clicked += (_, _) =>
                {
                    analytics.Filter.ThreadId = analytics.Selected.ThreadId;
                    Render();
                };
                detail.Add(drill);
            }
            detail.Add(CardPanel.Build(analytics.Selected, layout.ChartHeight + 40, analytics.Chart, null));
        }
        Arrange();
    }

    private async Task ApplyFiltersAsync()
    {
        string? nextCurrency = string.IsNullOrWhiteSpace(currency.Text) ? null : currency.Text.Trim();
        string? nextDomain = string.IsNullOrWhiteSpace(domain.Text) ? null : domain.Text.Trim();
        string? nextFrom = string.IsNullOrWhiteSpace(fromAt.Text) ? null : fromAt.Text.Trim();
        string? nextTo = string.IsNullOrWhiteSpace(toAt.Text) ? null : toAt.Text.Trim();
        try
        {
            analytics.Filter.Currency = nextCurrency;
            analytics.Filter.Domain = nextDomain;
            analytics.Filter.FromAt = nextFrom;
            analytics.Filter.ToAt = nextTo;
            analytics.Filter.ThreadId = null;
            analytics.Filter.Validate();
            analytics.FilterError = null;
            await analytics.ReloadAsync(CancellationToken.None);
        }
        catch (Exception error)
        {
            analytics.Filter.Currency = nextCurrency;
            analytics.FilterError = Safe(error);
        }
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
            analytics.FilterError = Safe(error);
            Render();
        }
    }

    private static string Safe(Exception error) =>
        error is ChatFault fault ? fault.Message :
        error is ArgumentException ? "Проверь фильтры периода и валюты." :
        "Не удалось выполнить действие. Повтори позже.";

    private void Arrange()
    {
        var layout = AnalyticsLayout.For(Width, DeviceInfo.Idiom == DeviceIdiom.Phone,
            DeviceInfo.Idiom == DeviceIdiom.Desktop);
        Children.Clear();
        ColumnDefinitions.Clear();
        if (layout.MasterDetail)
        {
            ColumnDefinitions.Add(new(GridLength.Star));
            ColumnDefinitions.Add(new(360));
            Grid.SetColumn(feedScroll, 0);
            Grid.SetColumn(detailScroll, 1);
            Children.Add(feedScroll);
            Children.Add(detailScroll);
        }
        else if (analytics.Selected == null)
            Children.Add(feedScroll);
        else
        {
            var back = AccountChrome.Action("К ленте");
            back.Clicked += (_, _) =>
            {
                analytics.ResetSelection();
                Render();
            };
            if (detail.Children.FirstOrDefault() is not Button)
                detail.Insert(0, back);
            Children.Add(detailScroll);
        }
    }
}
