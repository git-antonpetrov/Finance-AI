using System.Text.Json;
using System.Text.Json.Serialization;

namespace FinanceAI.Core.Transport;

// Одна незавершённая отправка. Решения сюда не попадают даже при потере ответа.
public sealed partial class RequestJournal(IProtectedStore store)
{
    private const string Slot = "pending-message";
    private readonly SemaphoreSlim gate = new(1);
    private sealed record Entry(string Subject, string Method, string Path, Guid Id, byte[] Body);

    [JsonSerializable(typeof(Entry))]
    private sealed partial class JournalJson : JsonSerializerContext;

    private async Task<Entry?> ReadAsync() =>
        await store.ReadAsync(Slot) is { } data ? JsonSerializer.Deserialize(data, JournalJson.Default.Entry) : null;

    public async Task<Guid?> PendingAsync(string subject) =>
        await ReadAsync() is { } entry && subject == entry.Subject ? entry.Id : null;

    public async Task<Guid> RecordAsync(string subject, Guid thread, byte[] body)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);
        var entry = new Entry(subject, "POST", $"/user/v1/dialogs/{thread}/messages", Guid.NewGuid(), body.ToArray());
        await gate.WaitAsync();
        try
        {
            if (await ReadAsync() != null)
                throw new InvalidOperationException("Reconcile the previous message first.");
            await store.WriteAsync(Slot, JsonSerializer.SerializeToUtf8Bytes(entry, JournalJson.Default.Entry));
            return entry.Id;
        }
        finally { gate.Release(); }
    }

    public async Task<HttpResponseMessage> SendAsync(string subject, Guid id, UserApi api, string token,
        CancellationToken cancellation)
    {
        await gate.WaitAsync(cancellation);
        try
        {
            var entry = await ReadAsync() ?? throw new InvalidOperationException();
            if (entry.Subject != subject || entry.Id != id || entry.Method != "POST" ||
                !entry.Path.EndsWith("/messages", StringComparison.Ordinal))
                throw new InvalidOperationException();
            return await api.SendAsync(HttpMethod.Post, entry.Path, id, entry.Body, token, cancellation);
        }
        finally { gate.Release(); }
    }

    public async Task ClearAsync(Guid? reconciledId = null)
    {
        await gate.WaitAsync();
        try
        {
            if (reconciledId != null && (await ReadAsync())?.Id != reconciledId)
                throw new InvalidOperationException();
            await store.WriteAsync(Slot, null);
        }
        finally { gate.Release(); }
    }
}
