using FinanceAI.Core.Analytics;
using FinanceAI.Features.Account;

namespace FinanceAI.Features.Analytics;

/// <summary>Показывает карточку отчёта, пометки неполноты и график выбранной валюты.</summary>
internal static class CardPanel
{
    public static View Build(AnalyticsCard card, double chartHeight, ChartSelection? selection, Action<AnalyticsCard>? open)
    {
        var stack = new VerticalStackLayout { Spacing = 8 };
        stack.Add(AccountChrome.Text(ValueFormatter.Stamp(card.GeneratedAt), 14, "Muted"));
        if (card.UsesFallback)
        {
            stack.Add(AccountChrome.Text(card.Fallback, 16, "Ink"));
            foreach (string cue in CardCues.For(card))
                stack.Add(AccountChrome.Text(cue, 14, "Muted"));
            return AccountChrome.Panel(stack);
        }

        var report = card.Report!;
        stack.Add(AccountChrome.Text(report.Scenario == "summary" ? "Сводка по счетам" : "Отчёт за период", 19, "Ink"));
        foreach (string cue in CardCues.For(card))
            stack.Add(AccountChrome.Text(cue, 14, "Muted"));
        foreach (var source in report.Sources)
        {
            string asOf = source.AsOf is { } stamp ? ValueFormatter.Stamp(stamp) : "время неизвестно";
            stack.Add(AccountChrome.Text(source.Source + " · " + StatusLabel(source.Status) + " · " + asOf, 14, "Muted"));
        }

        if (report.TotalsByCurrency != null)
        {
            foreach (var pair in report.TotalsByCurrency.OrderBy(item => item.Key, StringComparer.Ordinal))
            {
                stack.Add(AccountChrome.Text(pair.Key, 16, "Ink"));
                stack.Add(AccountChrome.Text("Доступно " + ValueFormatter.Amount(pair.Value.AvailableTotal, pair.Key), 16, "Ink"));
                stack.Add(AccountChrome.Text("Итого " + ValueFormatter.Amount(pair.Value.Total, pair.Key), 16, "Ink"));
            }
        }
        if (report.FlowsByCurrency != null)
        {
            foreach (var pair in report.FlowsByCurrency.OrderBy(item => item.Key, StringComparer.Ordinal))
            {
                stack.Add(AccountChrome.Text(pair.Key, 16, "Ink"));
                stack.Add(AccountChrome.Text("Чистый поток " + ValueFormatter.Amount(pair.Value.NetCashFlow, pair.Key), 16, "Ink"));
            }
        }
        if (report.Period is { } period)
            stack.Add(AccountChrome.Text(ValueFormatter.Stamp(period.StartAt) + " — " + ValueFormatter.Stamp(period.EndAt) +
                " · " + period.Timezone, 14, "Muted"));

        var series = ChartProjection.From(card);
        if (series.Length > 0)
        {
            var chartHost = new VerticalStackLayout { Spacing = 8 };
            var chart = new InteractiveChart(chartHeight);
            var state = selection ?? new ChartSelection();
            var table = new VerticalStackLayout { Spacing = 4 };
            int selectedSeries = 0;
            void ShowSeries(int index)
            {
                selectedSeries = index;
                chart.Bind(series[index], state);
                if (state.Series?.Points.Length > 0)
                    state.Select(0);
                table.Clear();
                foreach (var point in series[index].Points)
                    table.Add(AccountChrome.Text(point.Label + ": " + ValueFormatter.Amount(point.Amount, point.Currency), 14, "Ink"));
            }
            if (series.Length > 1)
            {
                var currencies = new HorizontalStackLayout { Spacing = 8 };
                for (int i = 0; i < series.Length; i++)
                {
                    int index = i;
                    var button = AccountChrome.Action(series[i].Currency, i == 0);
                    SemanticProperties.SetDescription(button, "Показать суммы в " + series[i].Currency);
                    button.Clicked += (_, _) => ShowSeries(index);
                    currencies.Add(button);
                }
                stack.Add(currencies);
            }
            ShowSeries(selectedSeries);
            chartHost.Add(chart);
            chartHost.Add(table);
            stack.Add(chartHost);
        }

        if (open != null)
        {
            var more = AccountChrome.Action("Открыть отчёт");
            more.Clicked += (_, _) => open(card);
            stack.Add(more);
        }
        return AccountChrome.Panel(stack);
    }

    private static string StatusLabel(string status) => status switch
    {
        "current" => "текущие данные",
        "stale" => "устаревшие данные",
        "empty" => "нет записей",
        "unavailable" => "недоступен",
        "insufficient_history" => "мало истории",
        "partial" => "неполные данные",
        _ => status
    };
}
