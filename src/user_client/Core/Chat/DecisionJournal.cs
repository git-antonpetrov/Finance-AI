using System.Text.Json;
using System.Text.Json.Serialization;
using FinanceAI.Core.Transport;

namespace FinanceAI.Core.Chat;

/// <summary>Хранит факт отправки решения. Повторная отправка после потери ответа запрещена.</summary>
public sealed partial class DecisionJournal(IProtectedStore store)
{
    private const string Slot = "pending-decision";
    private readonly SemaphoreSlim gate = new(1);

    /// <summary>Запись одной попытки решения.</summary>
    public sealed record Entry(string Subject, Guid ThreadId, string OperationId, string DraftHash, bool Approved,
        Guid RequestId);

    [JsonSerializable(typeof(Entry))]
    private sealed partial class DecisionJournalJson : JsonSerializerContext;

    /// <summary>Читает незакрытую попытку текущего владельца.</summary>
    public async Task<Entry?> PendingAsync(string subject) =>
        await ReadAsync() is { } entry && subject == entry.Subject ? entry : null;

    /// <summary>Снимает чужой остаток и возвращает запись только текущего владельца.</summary>
    public async Task BindAsync(string subject)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);
        await gate.WaitAsync();
        try
        {
            if (await ReadAsync() is { } entry && entry.Subject != subject)
                await store.WriteAsync(Slot, null);
        }
        finally { gate.Release(); }
    }

    /// <summary>Фиксирует решение до отправки. Чужая запись снимается, своя блокирует повтор.</summary>
    public async Task<Entry> RecordAsync(string subject, Guid threadId, string operationId, string draftHash,
        bool approved)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);
        var entry = new Entry(subject, threadId, operationId, draftHash, approved, Guid.NewGuid());
        await gate.WaitAsync();
        try
        {
            if (await ReadAsync() is { } existing)
            {
                if (existing.Subject == subject)
                    throw new InvalidOperationException("Reconcile the previous decision first.");
                await store.WriteAsync(Slot, null);
            }
            await store.WriteAsync(Slot, JsonSerializer.SerializeToUtf8Bytes(entry, DecisionJournalJson.Default.Entry));
            return entry;
        }
        finally { gate.Release(); }
    }

    /// <summary>Снимает запись после авторитетной сверки или выхода.</summary>
    public async Task ClearAsync(Guid? requestId = null)
    {
        await gate.WaitAsync();
        try
        {
            if (requestId != null && (await ReadAsync())?.RequestId != requestId)
                throw new InvalidOperationException();
            await store.WriteAsync(Slot, null);
        }
        finally { gate.Release(); }
    }

    private async Task<Entry?> ReadAsync() =>
        await store.ReadAsync(Slot) is { } data ? JsonSerializer.Deserialize(data, DecisionJournalJson.Default.Entry) : null;
}
