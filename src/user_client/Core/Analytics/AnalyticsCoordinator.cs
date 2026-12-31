using FinanceAI.Core.Chat;

namespace FinanceAI.Core.Analytics;

/// <summary>Держит ленту аналитики, фильтры, выбор карточки и состояние связи.</summary>
public sealed class AnalyticsCoordinator(AnalyticsClient client)
{
    public List<AnalyticsCard> Cards { get; } = [];
    public AnalyticsFilter Filter { get; } = new();
    public string? Cursor { get; private set; }
    public AnalyticsCard? Selected { get; private set; }
    public ChartSelection Chart { get; } = new();
    public bool Offline { get; private set; }
    public string? Banner { get; private set; }
    public string? FilterError { get; set; }
    public bool Loading { get; private set; }

    public event Action? Changed;

    /// <summary>Карточки после клиентского отбора по источнику и диалогу.</summary>
    public AnalyticsCard[] Visible => [.. Cards.Where(Filter.Matches)];

    /// <summary>Загружает ленту заново с текущими фильтрами.</summary>
    public async Task ReloadAsync(CancellationToken cancellation)
    {
        Filter.Validate();
        Cards.Clear();
        Cursor = null;
        Selected = null;
        await LoadAsync(null, cancellation, true);
    }

    /// <summary>Догружает следующую страницу.</summary>
    public Task LoadMoreAsync(CancellationToken cancellation) =>
        Cursor == null ? Task.CompletedTask : LoadAsync(Cursor, cancellation, false);

    /// <summary>Выбирает карточку и готовит первую серию графика.</summary>
    public void Select(AnalyticsCard card)
    {
        Selected = card;
        var series = ChartProjection.From(card);
        Chart.Bind(series.FirstOrDefault());
        if (Chart.Series?.Points.Length > 0)
            Chart.Select(0);
        Notify();
    }

    /// <summary>Снимает выбор карточки, сохраняя ленту и фильтры.</summary>
    public void ResetSelection()
    {
        Selected = null;
        Chart.Bind(null);
        Notify();
    }

    /// <summary>Сбрасывает ленту при смене владельца.</summary>
    public void Reset()
    {
        Cards.Clear();
        Cursor = null;
        Selected = null;
        Chart.Bind(null);
        Offline = false;
        Banner = null;
        FilterError = null;
        Loading = false;
        Filter.FromAt = null;
        Filter.ToAt = null;
        Filter.Currency = null;
        Filter.Domain = null;
        Filter.ThreadId = null;
        Notify();
    }

    private async Task LoadAsync(string? cursor, CancellationToken cancellation, bool restart)
    {
        Loading = true;
        Notify();
        try
        {
            var page = await client.ListAsync(AnalyticsClient.DefaultLimit, cursor, Filter.FromAt, Filter.ToAt,
                Filter.Currency, cancellation);
            if (restart)
                Cards.Clear();
            Cards.AddRange(page.Items);
            Cursor = page.NextCursor;
            Offline = false;
            Banner = null;
        }
        catch (ChatFault fault) when (fault.CursorStale)
        {
            Cards.Clear();
            Cursor = null;
            var page = await client.ListAsync(AnalyticsClient.DefaultLimit, null, Filter.FromAt, Filter.ToAt,
                Filter.Currency, cancellation);
            Cards.AddRange(page.Items);
            Cursor = page.NextCursor;
            Banner = "Список изменился. Данные загружены заново.";
        }
        catch (ChatFault fault) when (fault.Status == 0)
        {
            Offline = true;
            Banner = fault.Message;
        }
        finally
        {
            Loading = false;
            Notify();
        }
    }

    private void Notify() => Changed?.Invoke();
}
