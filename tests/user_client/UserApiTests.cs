using System.Net;
using System.Text;
using FinanceAI.Core.Transport;
using Xunit;

namespace FinanceAI.Tests;

public class UserApiTests
{
    [Fact]
    public void AssemblyDefaultsAndPairedOverridesAreValidated()
    {
        var defaults = Endpoints.FromAssembly(typeof(UserApiTests).Assembly);
        Assert.Equal("https://enroll.finance-ai.site/", defaults.Enrollment.AbsoluteUri);
        Assert.Equal("https://user.finance-ai.site/", defaults.User.AbsoluteUri);
        var paired = Endpoints.CreateValidated("https://enroll.test", "https://user.test");
        Assert.Equal("enroll.test", paired.Enrollment.Host);
        Assert.Throws<ArgumentException>(() => Endpoints.CreateValidated("https://enroll.test/path", "https://user.test"));
        Assert.Throws<ArgumentException>(() => Endpoints.CreateValidated("https://same.test", "https://same.test"));
    }
    private static UserApi Client(Func<HttpRequestMessage, Task<HttpResponseMessage>> send) =>
        new(new Stub(send), new("https://user.invalid"), false);

    [Fact]
    public async Task OnlyApprovedRoutesAcceptAuthentication()
    {
        Assert.Throws<ArgumentException>(() => new Endpoints(new("http://enroll.invalid"), new("https://user.invalid")));
        Assert.Throws<ArgumentException>(() => new Endpoints(new("https://user.invalid"), new("https://user.invalid")));
        int dispatched = 0;
        using var api = Client(_ =>
        {
            dispatched++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.TemporaryRedirect));
        });
        foreach (string route in new[] { "/enroll/v1/start", "/user/v1/../admin", "//other", "/user/v1/refresh" })
            await Assert.ThrowsAnyAsync<Exception>(() => api.SendAsync(HttpMethod.Post, route, Guid.NewGuid(),
                [], "synthetic", default));
        Assert.Equal(0, dispatched);
        await Assert.ThrowsAsync<HttpRequestException>(() => api.SendAsync(HttpMethod.Get, "/user/v1/profile",
            Guid.NewGuid(), null, "synthetic", default));
    }

    [Fact]
    public async Task RetrySurvivesRestartWithOriginalBodyAndIdentity()
    {
        var store = new MemoryStore();
        var journal = new RequestJournal(store);
        var thread = Guid.NewGuid();
        byte[] original = Encoding.UTF8.GetBytes("{ \"text\" : \" Ё  \" }");
        byte[] input = original.ToArray();
        Guid id = await journal.RecordAsync("a", thread, input);
        Array.Clear(input);
        int calls = 0;
        using var api = Client(async request =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal($"/user/v1/dialogs/{thread}/messages", request.RequestUri!.AbsolutePath);
            Assert.Equal(id.ToString(), request.Headers.GetValues("X-Request-ID").Single());
            Assert.Equal(original, await request.Content!.ReadAsByteArrayAsync());
            if (++calls == 1)
                throw new HttpRequestException();
            return new(HttpStatusCode.Accepted);
        });
        await Assert.ThrowsAsync<HttpRequestException>(() => journal.SendAsync("a", id, api, "test", default));
        journal = new RequestJournal(store);
        Assert.Null(await journal.PendingAsync("b"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => journal.SendAsync("b", id, api, "test", default));
        await Assert.ThrowsAsync<InvalidOperationException>(() => journal.RecordAsync("a", thread, original));
        using var accepted = await journal.SendAsync("a", id, api, "test", default);
        Assert.Equal(2, calls);
        await journal.ClearAsync(id);
        Assert.Null(await journal.PendingAsync("a"));
    }

    [Fact]
    public async Task CancelledWaiterDoesNotCancelSharedRotation()
    {
        var store = new MemoryStore();
        var session = new SessionCoordinator(store, new(store));
        var before = new TokenPair("access", "refresh");
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int calls = 0;
        using var api = Client(async request =>
        {
            Interlocked.Increment(ref calls);
            Assert.Null(request.Headers.Authorization);
            await ready.Task;
            return new(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"token_type":"bearer","access_token":"next","refresh_token":"new"}""")
            };
        });
        await session.StartAsync("a", api, before);
        using var stop = new CancellationTokenSource();
        var first = session.RefreshAsync(before, stop.Token);
        var others = Enumerable.Range(0, 12).Select(_ => session.RefreshAsync(before, default)).ToArray();
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        ready.SetResult();
        var results = await Task.WhenAll(others).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.All(results, result => Assert.Equal("next", result.Access));
        Assert.Same(results[0], await session.RefreshAsync(before, default));
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task LostRefreshLocksSessionAndLateResultCannotCrossOwners()
    {
        var store = new MemoryStore();
        var journal = new RequestJournal(store);
        var session = new SessionCoordinator(store, journal);
        var pair = new TokenPair("access", "refresh");
        using var api = Client(_ => throw new HttpRequestException());
        await session.StartAsync("a", api, pair);
        await journal.RecordAsync("a", Guid.NewGuid(), [1]);
        var late = new TaskCompletionSource<int>();
        var pending = session.RunAsync((_, _, _) => late.Task, default);
        await Assert.ThrowsAsync<HttpRequestException>(() => session.RefreshAsync(pair, default));
        Assert.Null(await store.ReadAsync("session"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => session.RefreshAsync(pair, default));
        using var other = Client(_ => throw new InvalidOperationException());
        await session.StartAsync("b", other, new TokenPair("b", "other"));
        Assert.Null(await journal.PendingAsync("a"));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => session.RefreshAsync(pair, default));
        late.SetResult(42);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        await session.LockAsync(true);
        Assert.Null(await store.ReadAsync("session"));
    }
}
