namespace FinanceAI.Core.Analytics;

/// <summary>Считает раскладку ленты аналитики для телефона и широкого экрана.</summary>
public readonly record struct AnalyticsLayout(bool Compact, int Columns, double ChartHeight, bool MasterDetail)
{
    /// <summary>Телефон остаётся одноколоночным. Широкий экран раскрывает сетку и детали.</summary>
    public static AnalyticsLayout For(double width, bool phone, bool desktop)
    {
        if (phone || (!desktop && width < 900) || width < 900)
            return new(true, 1, 168, false);
        if (width < 1200)
            return new(false, 2, 240, true);
        return new(false, 3, 280, true);
    }
}
