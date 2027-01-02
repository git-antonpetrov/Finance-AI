namespace FinanceAI.Core.Analytics;

/// <summary>Строит серии графика из структурированного отчёта, не извлекая числа из текста.</summary>
public static class ChartProjection
{
    /// <summary>Возвращает серии по валютам. Неизвестная карточка не даёт точек.</summary>
    public static ChartSeries[] From(AnalyticsCard card)
    {
        if (card.UsesFallback || card.Report == null)
            return [];
        var report = card.Report;
        if (report.Scenario == "summary" && report.TotalsByCurrency != null)
            return [.. report.TotalsByCurrency.OrderBy(pair => pair.Key, StringComparer.Ordinal)
                .Select(pair => Summary(pair.Key, pair.Value))];
        if (report.Scenario == "period_report" && report.FlowsByCurrency != null)
            return [.. report.FlowsByCurrency.OrderBy(pair => pair.Key, StringComparer.Ordinal)
                .Select(pair => Flows(pair.Key, pair.Value))];
        return [];
    }

    private static ChartSeries Summary(string currency, CurrencyTotals totals) => new(currency, "Сводка " + currency,
    [
        Point("available", "Доступно", totals.AvailableTotal, currency),
        Point("reserved", "В резерве", totals.ReservedTotal, currency),
        Point("restricted", "Ограничено", totals.RestrictedTotal, currency),
        Point("investment", "Инвестиции", totals.InvestmentTotal, currency),
        Point("total", "Итого", totals.Total, currency)
    ]);

    private static ChartSeries Flows(string currency, CurrencyFlows flows) => new(currency, "Потоки " + currency,
    [
        Point("income", "Доход", flows.Income, currency),
        Point("expense", "Расход", flows.Expense, currency),
        Point("commissions", "Комиссии", flows.Commissions, currency),
        Point("internal", "Внутренние переводы", flows.InternalTransfers, currency),
        Point("net", "Чистый поток", flows.NetCashFlow, currency)
    ]);

    private static ChartPoint Point(string key, string label, string amount, string currency) =>
        new(key, label, amount, currency, ValueFormatter.Magnitude(amount));
}
