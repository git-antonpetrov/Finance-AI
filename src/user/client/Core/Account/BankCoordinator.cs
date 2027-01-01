using System.Text.Json;
using FinanceAI.Core.Transport;

namespace FinanceAI.Core.Account;

public sealed class BankCoordinator(BankClient client, IProtectedStore store)
{
    private readonly SemaphoreSlim gate = new(1, 1);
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
        await SyncDismissalAsync(cancellation);
        return result;
    }

    public async Task AddAsync(string subject, string providerId, CancellationToken cancellation = default) =>
        await MutateAsync(subject, () => client.AddAsync(providerId, cancellation), cancellation);

    public async Task RemoveAsync(string subject, string providerId, CancellationToken cancellation = default) =>
        await MutateAsync(subject, () => client.RemoveAsync(providerId, cancellation), cancellation);

    public async Task DismissAsync(string subject, CancellationToken cancellation = default)
    {
        await SetOwnerAsync(subject, cancellation);
        dismissed = true;
        pendingDismissal = true;
        await SaveAsync(subject);
        try { await SyncDismissalAsync(cancellation); } catch (HttpRequestException) { }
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
        try { await action(); }
        catch { await ReconcileAsync(subject, cancellation); throw; }
        await ReconcileAsync(subject, cancellation);
    }

    private async Task ReconcileAsync(string subject, CancellationToken cancellation)
    {
        var result = await client.ListAsync(cancellation);
        if (owner == subject) Current = result;
    }

    private async Task SyncDismissalAsync(CancellationToken cancellation)
    {
        if (!pendingDismissal) return;
        await client.DismissOnboardingAsync(cancellation);
        pendingDismissal = false;
        if (owner != null) await SaveAsync(owner);
    }

    private async Task SetOwnerAsync(string subject, CancellationToken cancellation)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);
        if (owner == subject) return;
        Interlocked.Increment(ref generation);
        owner = subject;
        Current = null;
        dismissed = false;
        pendingDismissal = false;
        cancellation.ThrowIfCancellationRequested();
        var data = await store.ReadAsync(Key(subject));
        if (data != null)
        {
            var state = JsonSerializer.Deserialize<BankLocalState>(data);
            dismissed = state?.Dismissed == true;
            pendingDismissal = state?.Pending == true;
        }
    }

    private Task SaveAsync(string subject) => store.WriteAsync(Key(subject), JsonSerializer.SerializeToUtf8Bytes(new BankLocalState(dismissed, pendingDismissal)));
    private static string Key(string subject) => "banks-onboarding:" + subject;
    private sealed record BankLocalState(bool Dismissed, bool Pending);
}
