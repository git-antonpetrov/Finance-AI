namespace FinanceAI.Core.Chat;

/// <summary>Считает раскладку списка диалогов и переписки.</summary>
public readonly record struct ChatLayout(bool Compact, bool MasterDetail, double InlineChartHeight)
{
    /// <summary>На телефоне список и переписка сменяют друг друга. На широком экране они стоят рядом.</summary>
    public static ChatLayout For(double width, bool phone, bool desktop)
    {
        if (phone || (!desktop && width < 900) || width < 900)
            return new(true, false, 148);
        return new(false, true, 220);
    }
}
