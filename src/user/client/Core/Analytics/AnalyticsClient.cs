using System.Text.Json.Nodes;
using FinanceAI.Core.Chat;

namespace FinanceAI.Core.Analytics;

/// <summary>Читает ленту карточек аналитики с фильтрами контракта.</summary>
public sealed class AnalyticsClient(OwnerTransport transport)
{
    public const int DefaultLimit = 20;

    /// <summary>Читает страницу карточек. Поля фильтров передаются явно, включая null.</summary>
    public async Task<CursorPage<AnalyticsCard>> ListAsync(int limit, string? cursor, string? fromAt, string? toAt,
        string? currency, CancellationToken cancellation)
    {
        if (limit is < 1 or > 50)
            throw new ArgumentOutOfRangeException(nameof(limit));
        if (currency != null && (currency.Length != 3 || currency.Any(c => c is < 'A' or > 'Z')))
            throw new ArgumentException("Invalid currency.");
        var body = new JsonObject
        {
            ["limit"] = limit,
            ["cursor"] = cursor,
            ["from_at"] = fromAt,
            ["to_at"] = toAt,
            ["currency"] = currency
        };
        var json = await transport.PostAsync("/user/v1/analytics/list", body, Guid.NewGuid(), cancellation);
        return AnalyticsParser.Page(json);
    }
}
