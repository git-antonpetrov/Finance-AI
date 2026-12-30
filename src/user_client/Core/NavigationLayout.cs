namespace FinanceAI.Core;

public readonly record struct NavigationLayout(bool Bottom, int Width, bool Collapsed)
{
    public static NavigationLayout For(double width, bool phone, bool desktop, bool expanded)
    {
        if (phone || (!desktop && width < 900))
            return new(true, 520, false);
        if (width < 900 && !expanded)
            return new(false, 72, true);
        return new(false, width >= 1200 ? 232 : 200, false);
    }
}
