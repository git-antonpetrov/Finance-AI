using System.Text.Json;

namespace FinanceAI.Core.Transport;

public sealed class TokenPair(string access, string refresh)
{
    public string Access { get; } = access;
    public string Refresh { get; } = refresh;
}

public sealed class SessionCoordinator(IProtectedStore store, RequestJournal journal)
{
    private sealed class Session(string subject, UserApi api, TokenPair pair)
    {
        public readonly string Subject = subject;
        public readonly UserApi Api = api;
        public readonly CancellationTokenSource Lifetime = new();
        public TokenPair Tokens = pair;
        public Task<TokenPair>? Refresh;
    }

    private readonly SemaphoreSlim gate = new(1);
    private volatile Session? current;

    public async Task StartAsync(string subject, UserApi api, TokenPair pair)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);
        await gate.WaitAsync();
        try
        {
            await StopAsync(false);
            if (await journal.PendingAsync(subject) == null)
                await journal.ClearAsync();
            await SaveAsync(pair);
            current = new Session(subject, api, pair);
        }
        finally { gate.Release(); }
    }

    private Task SaveAsync(TokenPair pair)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pair.Access);
        ArgumentException.ThrowIfNullOrWhiteSpace(pair.Refresh);
        return store.WriteAsync("session", JsonSerializer.SerializeToUtf8Bytes(pair));
    }

    public async Task<T> RunAsync<T>(Func<UserApi, TokenPair, CancellationToken, Task<T>> action,
        CancellationToken cancellation)
    {
        var session = current ?? throw new InvalidOperationException("Login required.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellation, session.Lifetime.Token);
        T result = await action(session.Api, session.Tokens, linked.Token);
        if (session != current || linked.IsCancellationRequested)
        {
            (result as IDisposable)?.Dispose();
            throw new OperationCanceledException();
        }
        return result;
    }

    public async Task<TokenPair> RefreshAsync(TokenPair rejected, CancellationToken cancellation)
    {
        Task<TokenPair> flight;
        var session = current ?? throw new InvalidOperationException("Login required.");
        await gate.WaitAsync(cancellation);
        try
        {
            if (session != current)
                throw new OperationCanceledException();
            if (session.Tokens != rejected)
                return session.Tokens;
            flight = session.Refresh ??= RotateAsync(session);
        }
        finally { gate.Release(); }

        var pair = await flight.WaitAsync(cancellation);
        return session == current ? pair : throw new OperationCanceledException();
    }

    private async Task<TokenPair> RotateAsync(Session session)
    {
        try
        {
            var cancellation = session.Lifetime.Token;
            byte[] body = JsonSerializer.SerializeToUtf8Bytes(new { refresh_token = session.Tokens.Refresh });
            using var response = await session.Api.SendAsync(HttpMethod.Post, "/user/v1/refresh",
                Guid.NewGuid(), body, null, cancellation);
            response.EnsureSuccessStatusCode();
            var json = JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsByteArrayAsync(cancellation));
            if (json.GetProperty("token_type").GetString() != "bearer")
                throw new InvalidDataException();
            var next = new TokenPair(json.GetProperty("access_token").GetString()!,
                json.GetProperty("refresh_token").GetString()!);
            await gate.WaitAsync(cancellation);
            try
            {
                if (current != session)
                    throw new OperationCanceledException();
                await SaveAsync(next);
                session.Tokens = next;
                session.Refresh = null;
                return next;
            }
            finally { gate.Release(); }
        }
        catch
        {
            await gate.WaitAsync();
            try
            {
                if (current == session)
                    await StopAsync(false);
            }
            finally { gate.Release(); }
            throw;
        }
    }

    private async Task StopAsync(bool clearJournal)
    {
        var session = current;
        current = null;
        session?.Lifetime.Cancel();
        session?.Api.Dispose();
        try { await store.WriteAsync("session", null); }
        finally
        {
            if (clearJournal)
                await journal.ClearAsync();
        }
    }

    public async Task LockAsync(bool logout = false)
    {
        await gate.WaitAsync();
        try { await StopAsync(logout); }
        finally { gate.Release(); }
    }
}
