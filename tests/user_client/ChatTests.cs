using System.Net;
using System.Text;
using System.Text.Json;
using FinanceAI.Core.Chat;
using FinanceAI.Core.Transport;
using Xunit;

namespace FinanceAI.Tests;

public class ChatTests
{
    [Fact]
    public void WireExamplesKeepDialogHistoryAndDecisionShapes()
    {
        using var document = JsonDocument.Parse(File.ReadAllBytes(WirePath()));
        foreach (var example in document.RootElement.EnumerateArray())
        {
            string path = example.GetProperty("path").GetString()!;
            var body = example.GetProperty("body");
            var response = example.GetProperty("response");
            if (path == "/user/v1/dialogs/list")
            {
                Assert.Equal(20, body.GetProperty("limit").GetInt32());
                Assert.Equal(JsonValueKind.Null, body.GetProperty("cursor").ValueKind);
                var page = ChatParser.Dialogs(response);
                Assert.Single(page.Items);
                Assert.Equal("Сводка", page.Items[0].Preview);
                Assert.Null(page.NextCursor);
            }
            else if (path.EndsWith("/history", StringComparison.Ordinal))
            {
                var page = ChatParser.History(response);
                Assert.Single(page.Items);
                var message = page.Items[0];
                Assert.Equal("assistant", message.Role);
                Assert.Equal("unknown", message.Decision!.State);
                Assert.Equal("12.30", message.Decision.Terms.Amount);
                Assert.Equal("0.00", message.Decision.Terms.Fee);
                Assert.Equal(2, message.Cards.Length);
                Assert.Equal("10.20", message.Cards[0].Report!.TotalsByCurrency!["RUB"].AvailableTotal);
            }
            else if (path == "/user/v1/decisions/unresolved")
            {
                var page = ChatParser.Decisions(response);
                Assert.Equal("unknown", page.Items[0].State);
                Assert.Equal("Перевод", page.Items[0].Terms.Action);
                Assert.Equal("Демо", page.Items[0].Terms.Recipient);
            }
            else if (path.EndsWith("/messages", StringComparison.Ordinal))
            {
                Assert.Equal("Покажи сводку", body.GetProperty("message").GetString());
                var receipt = ChatParser.Receipt(response);
                Assert.Equal("queued", receipt.Status);
            }
            else if (path.EndsWith("/decisions", StringComparison.Ordinal) && path.Contains("/dialogs/", StringComparison.Ordinal))
            {
                Assert.False(body.GetProperty("approved").GetBoolean());
                Assert.Equal(64, body.GetProperty("draft_hash").GetString()!.Length);
            }
        }
    }

    [Fact]
    public void MessageRulesCountScalarsAndRejectEmptyText()
    {
        Assert.False(ChatRules.IsMessage("   "));
        Assert.False(ChatRules.IsMessage(new string('я', 8193)));
        Assert.True(ChatRules.IsMessage("Покажи сводку"));
        Assert.Equal(2, ChatRules.ScalarCount("😀я"));
    }

    [Fact]
    public void CompactAndWideChatLayoutsDiffer()
    {
        var phone = ChatLayout.For(390, true, false);
        var wide = ChatLayout.For(1280, false, true);
        Assert.True(phone.Compact);
        Assert.False(phone.MasterDetail);
        Assert.False(wide.Compact);
        Assert.True(wide.MasterDetail);
        Assert.True(wide.InlineChartHeight > phone.InlineChartHeight);
    }

    [Fact]
    public async Task DialogPaginationReloadsAfterStaleCursor()
    {
        int lists = 0;
        var harness = await Harness.Start(async request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/user/v1/dialogs/list")
            {
                lists++;
                var body = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync()).RootElement;
                if (lists == 2)
                {
                    Assert.Equal("cursor-1", body.GetProperty("cursor").GetString());
                    return Json(HttpStatusCode.Conflict, """{"detail":"cursor_stale"}""");
                }
                if (lists == 1)
                    return Json(HttpStatusCode.OK, DialogPage("cursor-1", "Первый"));
                return Json(HttpStatusCode.OK, DialogPage(null, "Свежий"));
            }
            if (path == "/user/v1/decisions/unresolved")
                return Json(HttpStatusCode.OK, """{"items":[],"next_cursor":null}""");
            throw new InvalidOperationException(path);
        });
        await harness.Chat.OpenAsync("a", default);
        Assert.Equal("Первый", harness.Chat.Dialogs[0].Preview);
        await harness.Chat.LoadMoreDialogsAsync(default);
        Assert.Equal("Свежий", harness.Chat.Dialogs[0].Preview);
        Assert.Equal(3, lists);
        harness.Dispose();
    }

    [Fact]
    public async Task HistoryStaleCursorReloadsCleanly()
    {
        var thread = Guid.Parse("00000000-0000-4000-8000-000000000003");
        int history = 0;
        var harness = await Harness.Start(async request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/user/v1/dialogs/list")
                return Json(HttpStatusCode.OK, DialogPage(null, "Сводка"));
            if (path == "/user/v1/decisions/unresolved")
                return Json(HttpStatusCode.OK, """{"items":[],"next_cursor":null}""");
            if (path.EndsWith("/history", StringComparison.Ordinal))
            {
                history++;
                var body = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync()).RootElement;
                if (history == 2)
                    return Json(HttpStatusCode.Conflict, """{"detail":"cursor_stale"}""");
                return Json(HttpStatusCode.OK, HistoryPage(history == 1 ? "hist-1" : null));
            }
            throw new InvalidOperationException(path);
        });
        await harness.Chat.OpenAsync("a", default);
        await harness.Chat.OpenThreadAsync(thread, default);
        Assert.Equal("hist-1", harness.Chat.HistoryCursor);
        await harness.Chat.LoadMoreHistoryAsync(default);
        Assert.Null(harness.Chat.HistoryCursor);
        Assert.Equal(3, history);
        harness.Dispose();
    }

    [Fact]
    public async Task MessageReplayPollsReceiptAndCancelsQueuedTask()
    {
        var thread = Guid.Parse("00000000-0000-4000-8000-000000000003");
        var task = Guid.Parse("00000000-0000-4000-8000-000000000004");
        Guid? seen = null;
        int polls = 0;
        var harness = await Harness.Start(async request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/user/v1/dialogs/list")
                return Json(HttpStatusCode.OK, DialogPage(null, "Сводка"));
            if (path == "/user/v1/decisions/unresolved")
                return Json(HttpStatusCode.OK, """{"items":[],"next_cursor":null}""");
            if (path.EndsWith("/history", StringComparison.Ordinal))
                return Json(HttpStatusCode.OK, HistoryPage(null));
            if (path.EndsWith("/messages", StringComparison.Ordinal))
            {
                var id = Guid.Parse(request.Headers.GetValues("X-Request-ID").Single());
                if (seen == null)
                {
                    seen = id;
                    throw new HttpRequestException();
                }
                Assert.Equal(seen, id);
                return Json(HttpStatusCode.Accepted, $$"""{"task_id":"{{task}}","thread_id":"{{thread}}","status":"queued"}""");
            }
            if (path == $"/user/v1/tasks/{task}")
            {
                polls++;
                string status = polls == 1 ? "queued" : "cancelled";
                return Json(HttpStatusCode.OK, $$"""{"task_id":"{{task}}","thread_id":"{{thread}}","status":"{{status}}","error":null,"result":null}""");
            }
            if (path == $"/user/v1/tasks/{task}/cancel")
                return Json(HttpStatusCode.OK, $$"""{"task_id":"{{task}}","thread_id":"{{thread}}","status":"cancelled","error":null,"result":null}""");
            throw new InvalidOperationException(path);
        });
        await harness.Chat.OpenAsync("a", default);
        await harness.Chat.OpenThreadAsync(thread, default);
        await Assert.ThrowsAsync<ChatFault>(() => harness.Chat.SendAsync("Покажи сводку", default));
        Assert.NotNull(await harness.Journal.PendingAsync("a"));
        await harness.Chat.ReplayPendingMessageAsync(default);
        Assert.Null(await harness.Journal.PendingAsync("a"));
        harness.Chat.ActiveReceipt = new TaskReceipt(task, thread, "queued");
        await harness.Chat.CancelActiveAsync(default);
        Assert.Equal("cancelled", harness.Chat.ActiveTask!.Status);
        harness.Dispose();
    }

    [Fact]
    public async Task DecisionUnknownStateBlocksRetryAndIncompleteTermsStayEmpty()
    {
        var thread = Guid.Parse("00000000-0000-4000-8000-000000000003");
        int decisions = 0;
        var harness = await Harness.Start(async request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/user/v1/dialogs/list")
                return Json(HttpStatusCode.OK, DialogPage(null, "Сводка"));
            if (path.EndsWith("/history", StringComparison.Ordinal))
                return Json(HttpStatusCode.OK, HistoryPage(null));
            if (path == "/user/v1/decisions/unresolved")
                return Json(HttpStatusCode.OK, Unresolved("unknown"));
            if (path.EndsWith("/decisions", StringComparison.Ordinal))
            {
                decisions++;
                return Json(HttpStatusCode.Conflict, """{"detail":"incomplete_terms"}""");
            }
            if (path.Contains("/tasks/", StringComparison.Ordinal))
                return Json(HttpStatusCode.OK, """{"task_id":"00000000-0000-4000-8000-000000000010","thread_id":"00000000-0000-4000-8000-000000000003","status":"succeeded","error":null,"result":null}""");
            throw new InvalidOperationException(path);
        });
        await harness.Chat.OpenAsync("a", default);
        Assert.True(harness.Chat.DecisionsBlocked);
        Assert.Contains("неизвестен", harness.Chat.Banner);
        var open = ChatParser.Decision(JsonDocument.Parse(UnresolvedItem("open")).RootElement);
        Assert.True(open.Terms.MonetaryComplete);
        var incomplete = open with { Terms = open.Terms with { Amount = null } };
        Assert.False(incomplete.Terms.MonetaryComplete);
        await Assert.ThrowsAsync<ChatFault>(() => harness.Chat.DecideAsync(incomplete, true, default));
        Assert.Equal(0, decisions);
        harness.Dispose();
    }

    [Fact]
    public async Task LostDecisionResponseDoesNotResend()
    {
        var thread = Guid.Parse("00000000-0000-4000-8000-000000000003");
        int decisions = 0;
        var harness = await Harness.Start(async request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/user/v1/dialogs/list")
                return Json(HttpStatusCode.OK, DialogPage(null, "Сводка"));
            if (path.EndsWith("/history", StringComparison.Ordinal))
                return Json(HttpStatusCode.OK, HistoryPage(null));
            if (path == "/user/v1/decisions/unresolved")
                return Json(HttpStatusCode.OK, Unresolved(decisions == 0 ? "open" : "unknown"));
            if (path.EndsWith("/decisions", StringComparison.Ordinal))
            {
                decisions++;
                throw new HttpRequestException();
            }
            throw new InvalidOperationException(path);
        });
        await harness.Chat.OpenAsync("a", default);
        var open = harness.Chat.Unresolved[0];
        Assert.Equal("open", open.State);
        await harness.Chat.DecideAsync(open, true, default);
        Assert.Equal(1, decisions);
        Assert.True(harness.Chat.DecisionsBlocked);
        await harness.Chat.RecheckAsync(default);
        Assert.Equal(1, decisions);
        harness.Dispose();
    }

    [Fact]
    public void MonetaryCompleteRequiresUppercaseCurrency()
    {
        var terms = new DecisionTerms("Перевод", "Демо", "12.30", "RUB", "0.00", "Разово", "Списание");
        Assert.True(terms.MonetaryComplete);
        Assert.False((terms with { Currency = "rub" }).MonetaryComplete);
        Assert.False((terms with { Currency = "RU" }).MonetaryComplete);
        Assert.False((terms with { Currency = "RUBB" }).MonetaryComplete);
        Assert.False((terms with { Currency = "RU1" }).MonetaryComplete);
    }

    [Fact]
    public async Task DecisionJournalClearsOnSignOutAndOwnerSwitch()
    {
        var store = new MemoryStore();
        var journal = new DecisionJournal(store);
        await journal.RecordAsync("a", Guid.NewGuid(), "demo-1", new string('a', 64), true);
        Assert.NotNull(await journal.PendingAsync("a"));
        var foreign = await journal.RecordAsync("b", Guid.NewGuid(), "demo-2", new string('b', 64), false);
        Assert.Null(await journal.PendingAsync("a"));
        Assert.Equal(foreign.RequestId, (await journal.PendingAsync("b"))!.RequestId);

        var harness = await Harness.Start(request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/user/v1/dialogs/list")
                return Task.FromResult(Json(HttpStatusCode.OK, DialogPage(null, "Сводка")));
            if (path == "/user/v1/decisions/unresolved")
                return Task.FromResult(Json(HttpStatusCode.OK, """{"items":[],"next_cursor":null}"""));
            throw new InvalidOperationException(path);
        });
        await harness.Decisions.RecordAsync("a", Guid.NewGuid(), "demo-1", new string('a', 64), true);
        await harness.Chat.SignOutAsync();
        Assert.Null(await harness.Decisions.PendingAsync("a"));
        await harness.Decisions.RecordAsync("a", Guid.NewGuid(), "demo-1", new string('a', 64), true);
        await harness.Chat.OpenAsync("b", default);
        Assert.Null(await harness.Decisions.PendingAsync("a"));
        Assert.Null(await harness.Decisions.PendingAsync("b"));
        harness.Dispose();
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound, "not_found")]
    [InlineData(HttpStatusCode.UnprocessableEntity, "invalid_decision")]
    public async Task DefinitiveDecisionRejectionClearsJournal(HttpStatusCode status, string detail)
    {
        var harness = await Harness.Start(async request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/user/v1/dialogs/list")
                return Json(HttpStatusCode.OK, DialogPage(null, "Сводка"));
            if (path.EndsWith("/history", StringComparison.Ordinal))
                return Json(HttpStatusCode.OK, HistoryPage(null));
            if (path == "/user/v1/decisions/unresolved")
                return Json(HttpStatusCode.OK, Unresolved("open"));
            if (path.EndsWith("/decisions", StringComparison.Ordinal))
                return Json(status, "{\"detail\":\"" + detail + "\"}");
            throw new InvalidOperationException(path);
        });
        await harness.Chat.OpenAsync("a", default);
        await Assert.ThrowsAsync<ChatFault>(() => harness.Chat.DecideAsync(harness.Chat.Unresolved[0], true, default));
        Assert.Null(await harness.Decisions.PendingAsync("a"));
        Assert.False(harness.Chat.DecisionsBlocked);
        harness.Dispose();
    }

    [Fact]
    public async Task ReconcileKeepsJournalUntilHistoryConfirmsOutcome()
    {
        Guid? requestId = null;
        int unresolvedCalls = 0;
        var harness = await Harness.Start(async request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/user/v1/dialogs/list")
                return Json(HttpStatusCode.OK, DialogPage(null, "Сводка"));
            if (path == "/user/v1/decisions/unresolved")
            {
                unresolvedCalls++;
                return Json(HttpStatusCode.OK, unresolvedCalls == 1 ? Unresolved("open") : """{"items":[],"next_cursor":null}""");
            }
            if (path.EndsWith("/decisions", StringComparison.Ordinal))
            {
                requestId = Guid.Parse(request.Headers.GetValues("X-Request-ID").Single());
                throw new HttpRequestException();
            }
            if (path.EndsWith("/history", StringComparison.Ordinal))
            {
                if (requestId == null)
                    return Json(HttpStatusCode.OK, HistoryPage(null));
                return Json(HttpStatusCode.OK, HistoryWithDecision(requestId.Value, "resolved"));
            }
            throw new InvalidOperationException(path);
        });
        await harness.Chat.OpenAsync("a", default);
        await harness.Chat.DecideAsync(harness.Chat.Unresolved[0], true, default);
        Assert.NotNull(await harness.Decisions.PendingAsync("a"));
        await harness.Chat.RecheckAsync(default);
        Assert.Null(await harness.Decisions.PendingAsync("a"));
        harness.Dispose();
    }

    [Fact]
    public async Task ReconcileDoesNotDropJournalWhenHistoryHasNoMatch()
    {
        int unresolvedCalls = 0;
        var harness = await Harness.Start(async request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/user/v1/dialogs/list")
                return Json(HttpStatusCode.OK, DialogPage(null, "Сводка"));
            if (path == "/user/v1/decisions/unresolved")
            {
                unresolvedCalls++;
                return Json(HttpStatusCode.OK, unresolvedCalls == 1 ? Unresolved("open") : """{"items":[],"next_cursor":null}""");
            }
            if (path.EndsWith("/decisions", StringComparison.Ordinal))
                throw new HttpRequestException();
            if (path.EndsWith("/history", StringComparison.Ordinal))
                return Json(HttpStatusCode.OK, HistoryPage(null));
            throw new InvalidOperationException(path);
        });
        await harness.Chat.OpenAsync("a", default);
        await harness.Chat.DecideAsync(harness.Chat.Unresolved[0], true, default);
        await harness.Chat.RecheckAsync(default);
        Assert.NotNull(await harness.Decisions.PendingAsync("a"));
        Assert.True(harness.Chat.DecisionsBlocked);
        harness.Dispose();
    }

    [Fact]
    public async Task LockResetThenOpenReloadsUnresolvedAndClearsComposer()
    {
        int unresolved = 0;
        var harness = await Harness.Start(request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/user/v1/dialogs/list")
                return Task.FromResult(Json(HttpStatusCode.OK, DialogPage(null, "Сводка")));
            if (path == "/user/v1/decisions/unresolved")
            {
                unresolved++;
                return Task.FromResult(Json(HttpStatusCode.OK, Unresolved("open")));
            }
            throw new InvalidOperationException(path);
        });
        await harness.Chat.OpenAsync("a", default);
        harness.Chat.Composer = "секретный черновик";
        Assert.Equal(1, unresolved);
        harness.Chat.Reset();
        Assert.Null(harness.Chat.Composer);
        Assert.Empty(harness.Chat.Unresolved);
        Assert.Null(harness.Chat.Subject);
        await harness.Chat.OpenAsync("a", default);
        Assert.Equal(2, unresolved);
        Assert.Single(harness.Chat.Unresolved);
        harness.Dispose();
    }

    [Fact]
    public async Task UnavailableReconciliationBlocksDecisions()
    {
        var harness = await Harness.Start(request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/user/v1/dialogs/list")
                return Task.FromResult(Json(HttpStatusCode.OK, DialogPage(null, "Сводка")));
            if (path == "/user/v1/decisions/unresolved")
                return Task.FromResult(Json(HttpStatusCode.ServiceUnavailable, """{"detail":"unavailable"}"""));
            throw new InvalidOperationException(path);
        });
        await harness.Chat.OpenAsync("a", default);
        Assert.True(harness.Chat.DecisionsBlocked);
        Assert.Equal("Не удалось проверить статус операций.", harness.Chat.Banner);
        harness.Dispose();
    }

    private static HttpResponseMessage Json(HttpStatusCode status, string body) => new(status)
    {
        Content = new StringContent(body, Encoding.UTF8, "application/json")
    };

    private static string DialogPage(string? cursor, string preview) =>
        "{\"items\":[{\"thread_id\":\"00000000-0000-4000-8000-000000000003\",\"updated_at\":\"2026-12-30T10:00:00Z\",\"preview\":\"" +
        preview + "\"}],\"next_cursor\":" + (cursor == null ? "null" : "\"" + cursor + "\"") + "}";

    private static string HistoryPage(string? cursor) =>
        "{\"items\":[{\"message_id\":\"00000000-0000-4000-8000-000000000005\",\"thread_id\":\"00000000-0000-4000-8000-000000000003\",\"task_id\":\"00000000-0000-4000-8000-000000000004\",\"role\":\"assistant\",\"created_at\":\"2026-12-30T10:00:00Z\",\"text\":\"Сводка\",\"status\":\"succeeded\",\"decision\":null,\"cards\":[]}],\"next_cursor\":" +
        (cursor == null ? "null" : "\"" + cursor + "\"") + "}";

    private static string Unresolved(string state) =>
        "{\"items\":[" + UnresolvedItem(state) + "],\"next_cursor\":null}";

    private static string UnresolvedItem(string state) =>
        "{\"thread_id\":\"00000000-0000-4000-8000-000000000003\",\"message_id\":\"00000000-0000-4000-8000-000000000005\",\"operation_id\":\"demo-1\",\"draft_hash\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"created_at\":\"2026-12-30T10:00:00Z\",\"expires_at\":\"2026-12-30T10:15:00Z\",\"terms\":{\"action\":\"Перевод\",\"recipient\":\"Демо\",\"amount\":\"12.30\",\"currency\":\"RUB\",\"fee\":\"0.00\",\"conditions\":\"Разово\",\"risk\":\"Списание\"},\"state\":\"" +
        state + "\",\"request_id\":null,\"task_id\":null,\"outcome\":null}";

    private static string HistoryWithDecision(Guid requestId, string state) =>
        "{\"items\":[{\"message_id\":\"00000000-0000-4000-8000-000000000005\",\"thread_id\":\"00000000-0000-4000-8000-000000000003\",\"task_id\":\"00000000-0000-4000-8000-000000000004\",\"role\":\"assistant\",\"created_at\":\"2026-12-30T10:00:00Z\",\"text\":\"Сводка\",\"status\":\"succeeded\",\"decision\":" +
        UnresolvedItem(state).Replace("\"request_id\":null", "\"request_id\":\"" + requestId + "\"") +
        ",\"cards\":[]}],\"next_cursor\":null}";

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

    private sealed class Harness : IDisposable
    {
        public required ChatCoordinator Chat { get; init; }
        public required RequestJournal Journal { get; init; }
        public required DecisionJournal Decisions { get; init; }
        public required SessionCoordinator Session { get; init; }
        public required UserApi Api { get; init; }

        public static async Task<Harness> Start(Func<HttpRequestMessage, Task<HttpResponseMessage>> send)
        {
            var store = new MemoryStore();
            var journal = new RequestJournal(store);
            var decisions = new DecisionJournal(store);
            var session = new SessionCoordinator(store, journal);
            var api = new UserApi(new Stub(send), new("https://user.invalid"), false);
            await session.StartAsync("a", api, new TokenPair("access", "refresh"));
            var client = new ChatClient(new OwnerTransport(session), session, journal);
            var chat = new ChatCoordinator(client, decisions, journal);
            return new() { Chat = chat, Journal = journal, Decisions = decisions, Session = session, Api = api };
        }

        public void Dispose() => Api.Dispose();
    }
}
