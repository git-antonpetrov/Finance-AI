namespace FinanceAI.Core.Analytics;

/// <summary>Группирует суммы по валюте и запрещает сложение разных валют.</summary>
public static class CurrencyGroups
{
    /// <summary>Возвращает коды валют отчёта в устойчивом порядке.</summary>
    public static string[] Codes(AnalyticsReport report)
    {
        var codes = new SortedSet<string>(StringComparer.Ordinal);
        Add(codes, report.TotalsByCurrency?.Keys);
        Add(codes, report.FlowsByCurrency?.Keys);
        Add(codes, report.MarketRevaluation?.Keys);
        Add(codes, report.NonCompletedOperations?.Keys);
        return [.. codes];
    }

    /// <summary>Собирает итоги по валютам без общего числа поверх разных валют.</summary>
    public static IReadOnlyDictionary<string, string> Totals(AnalyticsReport report)
    {
        if (report.TotalsByCurrency == null)
            return new Dictionary<string, string>();
        return report.TotalsByCurrency.ToDictionary(pair => pair.Key, pair => pair.Value.Total, StringComparer.Ordinal);
    }

    /// <summary>Отклоняет попытку сложить суммы разных валют.</summary>
    public static string SumSameCurrency(IEnumerable<(string Currency, string Amount)> values)
    {
        string? currency = null;
        decimal total = 0;
        int scale = 0;
        bool any = false;
        foreach (var (code, amount) in values)
        {
            if (currency == null)
                currency = code;
            else if (!string.Equals(currency, code, StringComparison.Ordinal))
                throw new InvalidOperationException("Different currencies cannot be summed.");
            decimal parsed = ValueFormatter.Magnitude(amount);
            total += parsed;
            scale = Math.Max(scale, ScaleOf(amount));
            any = true;
        }
        if (!any || currency == null)
            throw new InvalidOperationException("No amounts to sum.");
        return total.ToString("F" + scale, System.Globalization.CultureInfo.InvariantCulture);
    }

    private static void Add(SortedSet<string> codes, IEnumerable<string>? keys)
    {
        if (keys == null)
            return;
        foreach (string key in keys)
            codes.Add(key);
    }

    private static int ScaleOf(string amount)
    {
        int dot = amount.IndexOf('.');
        return dot < 0 ? 0 : amount.Length - dot - 1;
    }
}
