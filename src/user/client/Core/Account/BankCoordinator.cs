using System.Text.Json;
using FinanceAI.Core.Transport;

namespace FinanceAI.Core.Account;

public sealed class BankCoordinator(BankClient client, IProtectedStore store)
{
    private string? owner;
    private long generation;
    private bool dismissed;
    private bool pendingDismissal;

    public BankListResult? Current { get; private set; }
    public bool Dismissed => dismissed;

    public async Task<BankListResult> LoadAsync(string subject, CancellationToken cancellation = default)
    {
        await SetOwnerAsync(subject, cancellation);
        long entry = generation;
        var result = await client.ListAsync(cancellation);
        if (entry != generation || owner != subject) throw new OperationCanceledException(cancellation);
        Current = result;
        if (pendingDismissal) await SyncDismissalAsync(cancellation);
        if (entry != generation || owner != subject) throw new OperationCanceledException(cancellation);
        return result;
    }

    public async Task AddAsync(string subject, string providerId, CancellationToken cancellation = default) =>
        await MutateAsync(subject, () => client.AddAsync(providerId, cancellation), cancellation);

    /// <summary>Завершает первичный выбор по подтверждённой квитанции без ожидания повторной загрузки.</summary>
    public async Task SaveFirstAsync(string subject, string providerId, CancellationToken cancellation)
    {
        await SetOwnerAsync(subject, cancellation);
        if (Current is not { PromptFirstBank: true } || dismissed)
            throw new InvalidOperationException("Bank choice is no longer active.");
        await client.AddAsync(providerId, cancellation);
    }

    public async Task RemoveAsync(string subject, string providerId, CancellationToken cancellation = default) =>
        await MutateAsync(subject, () => client.RemoveAsync(providerId, cancellation), cancellation);

    public async Task DismissAsync(string subject, CancellationToken cancellation = default)
    {
        await SetOwnerAsync(subject, cancellation);
        dismissed = true;
        pendingDismissal = true;
        long entry = generation;
        await SaveAsync(subject);
        if (entry != generation || owner != subject) return;
        try { await SyncDismissalAsync(cancellation); }
        catch (HttpRequestException) { /* Повторяет синхронизацию при следующем входе. */ }
    }

    public void ExitEntry() { Interlocked.Increment(ref generation); Current = null; }

    public async Task ClearSensitiveStateAsync(bool logout = false)
    {
        Interlocked.Increment(ref generation);
        Current = null;
        dismissed = false;
        pendingDismissal = false;
        if (logout && owner != null) await store.WriteAsync(Key(owner), null);
        owner = null;
    }

    private async Task MutateAsync(string subject, Func<Task> action, CancellationToken cancellation)
    {
        await SetOwnerAsync(subject, cancellation);
        long entry = generation;
        try { await action(); }
        finally
        {
            if (entry == generation && owner == subject && !cancellation.IsCancellationRequested)
            {
                var result = await client.ListAsync(cancellation);
                if (entry == generation && owner == subject) Current = result;
            }
        }
    }

    private async Task SyncDismissalAsync(CancellationToken cancellation)
    {
        if (!pendingDismissal) return;
        string? subject = owner;
        await client.DismissOnboardingAsync(cancellation);
        if (owner != subject) return;
        pendingDismissal = false;
        if (owner != null) await SaveAsync(owner);
    }

    private async Task SetOwnerAsync(string subject, CancellationToken cancellation)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);
        cancellation.ThrowIfCancellationRequested();
        if (owner == subject) return;
        long entry = Interlocked.Increment(ref generation);
        owner = null;
        Current = null;
        dismissed = false;
        pendingDismissal = false;
        var data = await store.ReadAsync(Key(subject));
        cancellation.ThrowIfCancellationRequested();
        if (entry != generation) throw new OperationCanceledException(cancellation);
        if (data != null)
        {
            using var state = JsonDocument.Parse(data);
            dismissed = state.RootElement.GetProperty("Dismissed").GetBoolean();
            pendingDismissal = state.RootElement.GetProperty("Pending").GetBoolean();
        }
        owner = subject;
    }

    /// <summary>Сохраняет флаги в прежнем формате без рефлексии в сборке Android.</summary>
    private Task SaveAsync(string subject)
    {
        var state = new System.Text.Json.Nodes.JsonObject { ["Dismissed"] = dismissed, ["Pending"] = pendingDismissal };
        return store.WriteAsync(Key(subject), JsonSerializer.SerializeToUtf8Bytes(state, AccountJson.Default.JsonObject));
    }

    private static string Key(string subject) => "banks-onboarding:" + subject;
}
