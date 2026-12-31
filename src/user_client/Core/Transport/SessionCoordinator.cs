using System.Text.Json;
using System.Text.Json.Nodes;
using FinanceAI.Core.Account;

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
        public TokenPair? Previous;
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
            await StopAsync(false, false);
            if (await journal.PendingAsync(subject) == null)
                await journal.ClearAsync();
            await SaveAsync(subject, pair);
            current = new Session(subject, api, pair);
        }
        finally { gate.Release(); }
    }

    private Task SaveAsync(string subject, TokenPair pair)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);
        ArgumentException.ThrowIfNullOrWhiteSpace(pair.Access);
        ArgumentException.ThrowIfNullOrWhiteSpace(pair.Refresh);
        return store.WriteAsync("session", JsonSerializer.SerializeToUtf8Bytes(
            new SessionRecord(subject, pair.Access, pair.Refresh), AccountJson.Default.SessionRecord));
    }

    /// <summary>Восстанавливает сессию из защищённого хранилища после локальной разблокировки.</summary>
    public async Task<bool> TryRestoreAsync(UserApi api, CancellationToken cancellation)
    {
        if (current != null)
            return true;
        if (await store.ReadAsync("session") is not { } data)
        {
            api.Dispose();
            return false;
        }
        var record = JsonSerializer.Deserialize(data, AccountJson.Default.SessionRecord);
        if (record == null)
        {
            api.Dispose();
            return false;
        }
        await StartAsync(record.Subject, api, new TokenPair(record.Access, record.Refresh));
        cancellation.ThrowIfCancellationRequested();
        return true;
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
            if (session.Previous == rejected)
                return session.Tokens;
            if (session.Tokens != rejected)
                throw new OperationCanceledException();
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
            byte[] body = JsonSerializer.SerializeToUtf8Bytes(
                new JsonObject { ["refresh_token"] = session.Tokens.Refresh }, TransportJson.Default.JsonObject);
            using var response = await session.Api.SendAsync(HttpMethod.Post, "/user/v1/refresh",
                Guid.NewGuid(), body, null, cancellation);
            response.EnsureSuccessStatusCode();
            var json = JsonSerializer.Deserialize(await response.Content.ReadAsByteArrayAsync(cancellation), TransportJson.Default.JsonElement);
            if (json.GetProperty("token_type").GetString() != "bearer")
                throw new InvalidDataException();
            var next = new TokenPair(json.GetProperty("access_token").GetString()!,
                json.GetProperty("refresh_token").GetString()!);
            await gate.WaitAsync(cancellation);
            try
            {
                if (current != session)
                    throw new OperationCanceledException();
                await SaveAsync(session.Subject, next);
                session.Previous = session.Tokens;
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
                    await StopAsync(true, false);
            }
            finally { gate.Release(); }
            throw;
        }
    }

    private async Task StopAsync(bool clearStore, bool clearJournal)
    {
        var session = current;
        current = null;
        session?.Lifetime.Cancel();
        session?.Api.Dispose();
        try
        {
            if (clearStore)
                await store.WriteAsync("session", null);
        }
        finally
        {
            if (clearJournal)
                await journal.ClearAsync();
        }
    }

    /// <summary>Снимает сессию из памяти. При выходе также удаляет токены из хранилища.</summary>
    public async Task LockAsync(bool logout = false)
    {
        await gate.WaitAsync();
        try { await StopAsync(logout, logout); }
        finally { gate.Release(); }
    }
}
