namespace FinanceAI.Core.Analytics;

/// <summary>Хранит фильтры ленты и клиентский отбор по источнику и диалогу.</summary>
public sealed class AnalyticsFilter
{
    public string? FromAt { get; set; }
    public string? ToAt { get; set; }
    public string? Currency { get; set; }
    public string? Domain { get; set; }
    public Guid? ThreadId { get; set; }

    /// <summary>Проверяет полуинтервал времени, если заданы обе границы.</summary>
    public void Validate()
    {
        if (FromAt != null && ToAt != null && string.CompareOrdinal(FromAt, ToAt) >= 0)
            throw new ArgumentException("Period start must be earlier than end.");
        if (Currency != null && (Currency.Length != 3 || Currency.Any(c => c is < 'A' or > 'Z')))
            throw new ArgumentException("Invalid currency.");
    }

    /// <summary>Отбирает карточки по источнику и диалогу, не меняя серверный отчёт.</summary>
    public bool Matches(AnalyticsCard card)
    {
        if (ThreadId is { } thread && card.ThreadId != thread)
            return false;
        if (string.IsNullOrEmpty(Domain))
            return true;
        if (card.UsesFallback || card.Report == null)
            return card.Fallback.Contains(Domain, StringComparison.OrdinalIgnoreCase);
        return card.Report.Sources.Any(source =>
            string.Equals(source.Source, Domain, StringComparison.OrdinalIgnoreCase));
    }
}
