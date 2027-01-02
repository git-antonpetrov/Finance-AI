namespace FinanceAI.Core.Analytics;

/// <summary>Описывает источник отчёта и момент последнего наблюдения.</summary>
public sealed record AnalyticsSource(string Source, string Status, DateTimeOffset? AsOf);

/// <summary>Хранит суммы одной валюты без сложения с другими валютами.</summary>
public sealed record CurrencyTotals(
    string AvailableTotal,
    string ReservedTotal,
    string RestrictedTotal,
    string InvestmentTotal,
    string Total);

/// <summary>Хранит потоки одной валюты за период.</summary>
public sealed record CurrencyFlows(
    string Income,
    string Expense,
    string Commissions,
    string InternalTransfers,
    string NetCashFlow,
    IReadOnlyDictionary<string, string> InternalBreakdown);

/// <summary>Хранит число и сумму незавершённых операций.</summary>
public sealed record OperationBucket(int Count, string Amount);

/// <summary>Описывает границы периода отчёта.</summary>
public sealed record ReportPeriod(DateTimeOffset StartAt, DateTimeOffset EndAt, string Timezone);

/// <summary>Содержит проверенный отчёт карточки версии 1.</summary>
public sealed record AnalyticsReport(
    string Scenario,
    AnalyticsSource[] Sources,
    bool IsPartial,
    string CoverageNote,
    string[] Warnings,
    IReadOnlyDictionary<string, CurrencyTotals>? TotalsByCurrency,
    ReportPeriod? Period,
    IReadOnlyDictionary<string, CurrencyFlows>? FlowsByCurrency,
    IReadOnlyDictionary<string, IReadOnlyDictionary<string, OperationBucket>>? NonCompletedOperations,
    string[]? Unclassified,
    IReadOnlyDictionary<string, string>? MarketRevaluation);

/// <summary>Карточка аналитики из истории диалога или ленты.</summary>
public sealed record AnalyticsCard(
    int Version,
    Guid CardId,
    Guid ThreadId,
    Guid MessageId,
    DateTimeOffset GeneratedAt,
    string Fallback,
    AnalyticsReport? Report)
{
    public const int SupportedVersion = 1;

    /// <summary>Неизвестная или пустая карточка показывается только безопасным текстом.</summary>
    public bool UsesFallback => Version > SupportedVersion || Report == null;
}

/// <summary>Страница курсорной выборки.</summary>
public sealed record CursorPage<T>(T[] Items, string? NextCursor);

/// <summary>Точка графика с точной суммой и валютой.</summary>
public sealed record ChartPoint(string Key, string Label, string Amount, string Currency, decimal Magnitude);

/// <summary>Набор точек одной валюты. Разные валюты не объединяются.</summary>
public sealed record ChartSeries(string Currency, string Title, ChartPoint[] Points);
