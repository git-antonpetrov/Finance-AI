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

    /// <summary>Ð—Ð°Ð²ÐµÑ€ÑˆÐ°ÐµÑ‚ Ð¿ÐµÑ€Ð²Ð¸Ñ‡Ð½Ñ‹Ð¹ Ð²Ñ‹Ð±Ð¾Ñ€ Ð¿Ð¾ Ð¿Ð¾Ð´Ñ‚Ð²ÐµÑ€Ð¶Ð´Ñ‘Ð½Ð½Ð¾Ð¹ ÐºÐ²Ð¸Ñ‚Ð°Ð½Ñ†Ð¸Ð¸ Ð±ÐµÐ· Ð¾Ð¶Ð¸Ð´Ð°Ð½Ð¸Ñ Ð¿Ð¾Ð²Ñ‚Ð¾Ñ€Ð½Ð¾Ð¹ Ð·Ð°Ð³Ñ€ÑƒÐ·ÐºÐ¸.</summary>
    public async Task SaveFirstAsync(string subject, string providerId, CancellationToken cancellation)
    {
        await SetOwnerAsync(subject, cancellation);
        if (Current is not { PromptFirstBank: true } || dismissed)
            throw new InvalidOperationException("Bank choice is no longer active.");
        await client.AddAsync(providerId, cancellation);
    }

    public async Task ReplaceTokenAsync(string subject, CancellationToken cancellation = default)\n    {\n        await SetOwnerAsync(subject, cancellation);\n        var current = await client.ListAsync(cancellation);\n        var link = current.Banks.SingleOrDefault(x => x.Bank.ProviderId == "tinvest_mcp");\n        if (link is null || !string.Equals(link.State, "token_required", StringComparison.Ordinal)) throw new InvalidOperationException("Требуется токен.");\n        Current = current;\n    }\n\n    public async Task RemoveAsync(string subject, string providerId, CancellationToken cancellation = default) =>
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
        catch (HttpRequestException) { /* ÐŸÐ¾Ð²Ñ‚Ð¾Ñ€ÑÐµÑ‚ ÑÐ¸Ð½Ñ…Ñ€Ð¾Ð½Ð¸Ð·Ð°Ñ†Ð¸ÑŽ Ð¿Ñ€Ð¸ ÑÐ»ÐµÐ´ÑƒÑŽÑ‰ÐµÐ¼ Ð²Ñ…Ð¾Ð´Ðµ. */ }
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

    /// <summary>Ð¡Ð¾Ñ…Ñ€Ð°Ð½ÑÐµÑ‚ Ñ„Ð»Ð°Ð³Ð¸ Ð² Ð¿Ñ€ÐµÐ¶Ð½ÐµÐ¼ Ñ„Ð¾Ñ€Ð¼Ð°Ñ‚Ðµ Ð±ÐµÐ· Ñ€ÐµÑ„Ð»ÐµÐºÑÐ¸Ð¸ Ð² ÑÐ±Ð¾Ñ€ÐºÐµ Android.</summary>
    private Task SaveAsync(string subject)
    {
        var state = new System.Text.Json.Nodes.JsonObject { ["Dismissed"] = dismissed, ["Pending"] = pendingDismissal };
        return store.WriteAsync(Key(subject), JsonSerializer.SerializeToUtf8Bytes(state, AccountJson.Default.JsonObject));
    }

    private static string Key(string subject) => "banks-onboarding:" + subject;
}

