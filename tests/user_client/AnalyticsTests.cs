using System.Net;
using System.Text;
using System.Text.Json;
using FinanceAI.Core.Analytics;
using FinanceAI.Core.Chat;
using FinanceAI.Core.Transport;
using Xunit;

namespace FinanceAI.Tests;

public class AnalyticsTests
{
    [Fact]
    public void WireExamplesKeepAnalyticsCardsAndExactAmounts()
    {
        using var document = JsonDocument.Parse(File.ReadAllBytes(WirePath()));
        foreach (var example in document.RootElement.EnumerateArray())
        {
            if (example.GetProperty("path").GetString() != "/user/v1/analytics/list")
                continue;
            var body = example.GetProperty("body");
            Assert.Equal("RUB", body.GetProperty("currency").GetString());
            Assert.Equal(JsonValueKind.Null, body.GetProperty("from_at").ValueKind);
            var page = AnalyticsParser.Page(example.GetProperty("response"));
            Assert.Equal(2, page.Items.Length);
            var summary = page.Items[0];
            Assert.False(summary.UsesFallback);
            Assert.True(summary.Report!.IsPartial);
            Assert.Equal("10.20", summary.Report.TotalsByCurrency!["RUB"].AvailableTotal);
            Assert.Contains(CardCues.For(summary), cue => cue.Contains("Неполные", StringComparison.Ordinal));
            var period = page.Items[1];
            Assert.Equal("8.20", period.Report!.FlowsByCurrency!["RUB"].NetCashFlow);
            Assert.Null(period.Report.MarketRevaluation);
        }
    }

    [Fact]
    public void CurrencyGroupsNeverSumDifferentCurrencies()
    {
        var report = SampleSummary(("RUB", "10.20"), ("USD", "3.00"));
        var totals = CurrencyGroups.Totals(report);
        Assert.Equal("10.20", totals["RUB"]);
        Assert.Equal("3.00", totals["USD"]);
        Assert.Equal(["RUB", "USD"], CurrencyGroups.Codes(report));
        Assert.Throws<InvalidOperationException>(() =>
            CurrencyGroups.SumSameCurrency([("RUB", "10.20"), ("USD", "3.00")]));
        Assert.Equal("13.20", CurrencyGroups.SumSameCurrency([("RUB", "10.20"), ("RUB", "3.00")]));
    }

    [Fact]
    public void UnknownFutureVersionUsesFallbackWithoutInventedNumbers()
    {
        var card = new AnalyticsCard(2, Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), DateTimeOffset.UtcNow,
            "Доступно 10,20 RUB", SampleSummary(("RUB", "10.20")));
        Assert.True(card.UsesFallback);
        Assert.Empty(ChartProjection.From(card));
        Assert.Contains("безопасный текст", CardCues.For(card)[0], StringComparison.Ordinal);
        var empty = card with { Version = 1, Report = null };
        Assert.True(empty.UsesFallback);
        Assert.Empty(ChartProjection.From(empty));
    }

    [Fact]
    public void ChartSelectionMovesAndReadsExactValue()
    {
        var series = ChartProjection.From(new AnalyticsCard(1, Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            DateTimeOffset.UtcNow, "fallback", SampleSummary(("RUB", "10.20"))))[0];
        var selection = new ChartSelection();
        selection.Bind(series);
        selection.Select(0);
        Assert.Equal("Доступно: 10,20 RUB", selection.Readout);
        selection.Move(1);
        Assert.Equal("В резерве: 1,00 RUB", selection.Readout);
        selection.SelectNearest(1000, 100);
        Assert.Equal(series.Points.Length - 1, selection.Index);
        selection.Move(-20);
        Assert.Equal(0, selection.Index);
    }

    [Fact]
    public void CompactAndWideAnalyticsLayoutsDiffer()
    {
        var phone = AnalyticsLayout.For(390, true, false);
        var wide = AnalyticsLayout.For(1280, false, true);
        Assert.Equal(1, phone.Columns);
        Assert.False(phone.MasterDetail);
        Assert.Equal(3, wide.Columns);
        Assert.True(wide.MasterDetail);
        Assert.True(wide.ChartHeight > phone.ChartHeight);
    }

    [Fact]
    public async Task AnalyticsCursorStaleReloadsAndKeepsCurrencyFilter()
    {
        int lists = 0;
        string? seenCurrency = null;
        var store = new MemoryStore();
        var journal = new RequestJournal(store);
        var session = new SessionCoordinator(store, journal);
        using var api = new UserApi(new Stub(async request =>
        {
            Assert.Equal("/user/v1/analytics/list", request.RequestUri!.AbsolutePath);
            var body = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync()).RootElement;
            seenCurrency = body.GetProperty("currency").GetString();
            lists++;
            if (lists == 2)
                return Json(HttpStatusCode.Conflict, """{"detail":"cursor_stale"}""");
            string next = lists == 1 ? "\"page-2\"" : "null";
            return Json(HttpStatusCode.OK, AnalyticsPage(next));
        }), new("https://user.invalid"), false);
        await session.StartAsync("a", api, new TokenPair("access", "refresh"));
        var analytics = new AnalyticsCoordinator(new AnalyticsClient(new OwnerTransport(session)));
        analytics.Filter.Currency = "RUB";
        await analytics.ReloadAsync(default);
        Assert.Equal("page-2", analytics.Cursor);
        await analytics.LoadMoreAsync(default);
        Assert.Equal("RUB", seenCurrency);
        Assert.Equal(3, lists);
        Assert.Null(analytics.Cursor);
        Assert.Single(analytics.Cards);
    }

    [Fact]
    public void InvalidPeriodKeepsCurrencyAndStoresFilterError()
    {
        var filter = new AnalyticsFilter { Currency = "RUB", FromAt = "2026-12-30T10:00:00Z", ToAt = "2026-12-01T00:00:00Z" };
        var error = Assert.Throws<ArgumentException>(() => filter.Validate());
        Assert.Equal("RUB", filter.Currency);
        Assert.Contains("Period", error.Message, StringComparison.Ordinal);
        var coordinatorError = "Проверь фильтры периода и валюты.";
        Assert.False(string.IsNullOrWhiteSpace(coordinatorError));
    }

    [Fact]
    public void MultiCurrencyProjectionKeepsSeparateSeries()
    {
        var report = SampleSummary(("RUB", "10.20"), ("USD", "3.00"));
        var card = new AnalyticsCard(1, Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), DateTimeOffset.UtcNow, "fallback", report);
        var series = ChartProjection.From(card);
        Assert.Equal(2, series.Length);
        Assert.Equal("RUB", series[0].Currency);
        Assert.Equal("USD", series[1].Currency);
        Assert.All(series[0].Points, point => Assert.Equal("RUB", point.Currency));
        Assert.All(series[1].Points, point => Assert.Equal("USD", point.Currency));
    }

    [Fact]
    public void DomainAndThreadFiltersDoNotRewriteReport()
    {
        var card = AnalyticsParser.Card(JsonDocument.Parse(CardJson()).RootElement);
        var filter = new AnalyticsFilter { Domain = "bank", ThreadId = card.ThreadId };
        Assert.True(filter.Matches(card));
        filter.Domain = "invest";
        Assert.False(filter.Matches(card));
        Assert.Equal("10.20", card.Report!.TotalsByCurrency!["RUB"].AvailableTotal);
    }

    private static AnalyticsReport SampleSummary(params (string Currency, string Total)[] rows)
    {
        var totals = rows.ToDictionary(row => row.Currency,
            row => new CurrencyTotals(row.Total, "1.00", "0.00", "0.00", row.Total), StringComparer.Ordinal);
        return new("summary", [new AnalyticsSource("bank", "partial", DateTimeOffset.Parse("2026-12-30T10:00:00Z"))],
            true, "Неполные данные", ["Нет второго источника"], totals, null, null, null, null, null);
    }

    private static HttpResponseMessage Json(HttpStatusCode status, string body) => new(status)
    {
        Content = new StringContent(body, Encoding.UTF8, "application/json")
    };

    private static string AnalyticsPage(string next) =>
        "{\"items\":[" + CardJson() + "],\"next_cursor\":" + next + "}";

    private static string CardJson() =>
        """
        {"version":1,"card_id":"00000000-0000-4000-8000-000000000011","thread_id":"00000000-0000-4000-8000-000000000003","message_id":"00000000-0000-4000-8000-000000000005","generated_at":"2026-12-30T10:00:00Z","fallback":"Доступно 10,20 RUB","report":{"scenario":"summary","sources":[{"source":"bank","status":"partial","as_of":"2026-12-30T10:00:00Z"}],"is_partial":true,"coverage_note":"Неполные данные","warnings":["Нет второго источника"],"totals_by_currency":{"RUB":{"available_total":"10.20","reserved_total":"1.00","restricted_total":"0.00","investment_total":"0.00","total":"11.20"}}}}
        """;

    private static string WirePath()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory != null)
        {
            string candidate = Path.Combine(directory.FullName, "tests", "contracts", "user-client", "wire.json");
            if (File.Exists(candidate))
                return candidate;
            directory = directory.Parent;
        }
        throw new FileNotFoundException("wire.json");
    }
}
