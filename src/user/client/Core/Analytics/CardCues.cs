namespace FinanceAI.Core.Analytics;

/// <summary>Собирает явные признаки неполноты и устаревания без подмены отсутствующих данных нулём.</summary>
public static class CardCues
{
    /// <summary>Возвращает текстовые пометки для карточки. Пустой список означает полные текущие данные.</summary>
    public static string[] For(AnalyticsCard card)
    {
        if (card.UsesFallback)
            return ["Показан безопасный текст: карточка этой версии недоступна для разбора."];
        var report = card.Report!;
        var cues = new List<string>();
        if (report.IsPartial)
            cues.Add(string.IsNullOrWhiteSpace(report.CoverageNote) ? "Данные неполные." : report.CoverageNote);
        foreach (var source in report.Sources)
        {
            string? cue = source.Status switch
            {
                "stale" => "Источник " + source.Source + " устарел.",
                "partial" => "Источник " + source.Source + " передал неполные данные.",
                "unavailable" => "Источник " + source.Source + " недоступен.",
                "empty" => "Источник " + source.Source + " не содержит записей.",
                "insufficient_history" => "У источника " + source.Source + " недостаточно истории.",
                _ => null
            };
            if (cue != null)
                cues.Add(cue);
        }
        cues.AddRange(report.Warnings.Where(item => !string.IsNullOrWhiteSpace(item)));
        return [.. cues.Distinct(StringComparer.Ordinal)];
    }
}
