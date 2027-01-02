using System.Text.Json;
using FinanceAI.Core.Transport;

namespace FinanceAI.Core.Account;

/// <summary>Ведёт инвентарь поставщиков владельца, поколения и восстановление после неоднозначного ответа.</summary>
public sealed class BankCoordinator(BankClient client, IProtectedStore store)
{
    private string? owner;
    private long generation;
    private bool dismissed;
    private bool pendingDismissal;
    private readonly HashSet<string> inflight = new(StringComparer.Ordinal);

    public BankListResult? Current { get; private set; }
    public bool Dismissed => dismissed;
    public string? Owner => owner;

    /// <summary>Число попыток сверки списка в пределах бюджета публикации.</summary>
    internal const int ConvergenceAttempts = 30;

    /// <summary>Пауза между чтениями списка, чтобы не исчерпать лимит запросов.</summary>
    internal static readonly TimeSpan ConvergencePollDelay = TimeSpan.FromMilliseconds(500);

    /// <summary>Ширина CSS-кадра изолированного входа.</summary>
    internal const int LoginFrameWidth = 720;

    /// <summary>Высота CSS-кадра изолированного входа.</summary>
    internal const int LoginFrameHeight = 1280;

    /// <summary>Загружает список текущего владельца и отбрасывает запоздалый ответ.</summary>
    public async Task<BankListResult> LoadAsync(string subject, CancellationToken cancellation = default)
    {
        await SetOwnerAsync(subject, cancellation);
        long entry = generation;
        var result = await client.ListAsync(cancellation);
        if (entry != generation || owner != subject)
            throw new OperationCanceledException(cancellation);
        Current = result;
        if (pendingDismissal)
            await SyncDismissalAsync(cancellation);
        if (entry != generation || owner != subject)
            throw new OperationCanceledException(cancellation);
        return result;
    }

    /// <summary>Подключает поставщика с актуальным поколением и перечитывает список.</summary>
    public Task AddAsync(string subject, string providerId, CancellationToken cancellation = default) =>
        MutateAsync(subject, providerId, () => ConnectCurrentAsync(providerId, cancellation), cancellation);

    /// <summary>Завершает первичный выбор по подтверждённой квитанции без ожидания повторной загрузки.</summary>
    public async Task SaveFirstAsync(string subject, string providerId, CancellationToken cancellation)
    {
        await SetOwnerAsync(subject, cancellation);
        if (Current is not { PromptFirstBank: true } || dismissed)
            throw new InvalidOperationException("Bank choice is no longer active.");
        var receipt = await ConnectCurrentAsync(providerId, cancellation);
        if (!string.Equals(receipt.ProviderId, providerId, StringComparison.Ordinal))
            throw new InvalidDataException();
    }

    /// <summary>Отключает поставщика и ждёт подтверждённого отсутствия в списке.</summary>
    public Task RemoveAsync(string subject, string providerId, CancellationToken cancellation = default) =>
        MutateAsync(subject, providerId, () => DisconnectAndWaitAsync(providerId, cancellation), cancellation);

    /// <summary>Готовит замену токена: отключение, ожидание absent и новое подключение.</summary>
    public async Task<BankConnection> ReplaceTokenAsync(string subject, CancellationToken cancellation = default)
    {
        await SetOwnerAsync(subject, cancellation);
        const string providerId = "tinvest_mcp";
        BeginMutation(providerId);
        long entry = generation;
        try
        {
            var current = await ReloadAsync(subject, entry, cancellation);
            var link = RequireLink(current, providerId);
            if (link.State is "absent")
                throw new InvalidOperationException("Подключение Т-Инвестиции отсутствует.");
            await client.DisconnectAsync(providerId, link.Generation, cancellation);
            current = await WaitForStateAsync(subject, entry, providerId, "absent", cancellation);
            link = RequireLink(current, providerId);
            await client.ConnectAsync(providerId, link.Generation, cancellation);
            current = await WaitForStateAsync(subject, entry, providerId, "token_required", cancellation);
            return RequireLink(current, providerId);
        }
        catch (HttpRequestException)
        {
            await ReloadQuietlyAsync(subject, entry, cancellation);
            throw;
        }
        finally
        {
            inflight.Remove(providerId);
        }
    }

    /// <summary>Отправляет свежий токен только в состоянии token_required нового поколения.</summary>
    public async Task<BankConnection> SubmitTokenAsync(
        string subject,
        long expectedGeneration,
        string token,
        CancellationToken cancellation = default,
        TimeSpan? pollDelay = null)
    {
        await SetOwnerAsync(subject, cancellation);
        const string providerId = "tinvest_mcp";
        BeginMutation(providerId);
        long entry = generation;
        try
        {
            var current = Current ?? await ReloadAsync(subject, entry, cancellation);
            var link = RequireLink(current, providerId);
            if (link.Generation != expectedGeneration || link.State != "token_required")
                throw new InvalidOperationException("Привязка токена изменилась.");
            try
            {
                await client.SubmitTokenAsync(link.Generation, token, cancellation);
            }
            catch (HttpRequestException)
            {
                await ReloadQuietlyAsync(subject, entry, cancellation);
                throw;
            }

            current = await WaitUntilAsync(
                subject,
                entry,
                providerId,
                state => state is "ready" or "unavailable" or "token_required" or "absent",
                cancellation,
                pollDelay);
            return RequireLink(current, providerId);
        }
        finally
        {
            inflight.Remove(providerId);
        }
    }

    /// <summary>Открывает вход в банк для текущего поколения.</summary>
    public async Task<BankLoginSession> StartLoginAsync(
        string subject, string providerId, CancellationToken cancellation = default)
    {
        await SetOwnerAsync(subject, cancellation);
        var current = Current ?? await LoadAsync(subject, cancellation);
        var link = RequireLink(current, providerId);
        return await client.StartLoginAsync(providerId, link.Generation, cancellation);
    }

    /// <summary>Читает кадр активного входа.</summary>
    public Task<BankLoginFrame> ReadLoginFrameAsync(
        string providerId, long generationValue, Guid loginId, CancellationToken cancellation = default) =>
        client.ReadLoginFrameAsync(providerId, generationValue, loginId, cancellation);

    /// <summary>Ждёт устойчивое состояние банка после завершения изолированного входа.</summary>
    public async Task<BankConnection> WaitUntilLoginSettledAsync(
        string subject,
        string providerId,
        CancellationToken cancellation = default,
        TimeSpan? pollDelay = null)
    {
        await SetOwnerAsync(subject, cancellation);
        long entry = generation;
        var current = await WaitUntilAsync(
            subject,
            entry,
            providerId,
            state => state is "ready" or "unavailable" or "login_required" or "auth_required" or "absent",
            cancellation,
            pollDelay);
        return RequireLink(current, providerId);
    }

    /// <summary>Останавливает опрос кадра, когда вход уже не показывает форму банка.</summary>
    public static bool StopsLoginFramePoll(string state) =>
        state is "verifying" or "publishing" or "ready" or "unavailable";

    /// <summary>Возвращает владельца к списку, пока сервер публикует результат входа.</summary>
    public static bool ReturnsFromLoginFrame(string state) =>
        state is "verifying" or "publishing" or "ready";

    /// <summary>Распознаёт истекший сеанс входа по коду 410 или detail login_expired.</summary>
    public static bool IsExpiredLoginFault(AccountFault fault) =>
        fault.Status == 410 || fault.Detail == "login_expired";

    /// <summary>Переводит касание AspectFit в координаты кадра 720×1280.</summary>
    public static (int X, int Y)? MapFrameTap(double tapX, double tapY, double viewWidth, double viewHeight)
    {
        if (viewWidth <= 0 || viewHeight <= 0)
            return null;
        double scale = Math.Min(viewWidth / LoginFrameWidth, viewHeight / LoginFrameHeight);
        if (scale <= 0)
            return null;
        double displayWidth = LoginFrameWidth * scale;
        double displayHeight = LoginFrameHeight * scale;
        double offsetX = (viewWidth - displayWidth) / 2;
        double offsetY = (viewHeight - displayHeight) / 2;
        double localX = tapX - offsetX;
        double localY = tapY - offsetY;
        if (localX < 0 || localY < 0 || localX >= displayWidth || localY >= displayHeight)
            return null;
        int x = Math.Clamp((int)(localX / scale), 0, LoginFrameWidth - 1);
        int y = Math.Clamp((int)(localY / scale), 0, LoginFrameHeight - 1);
        return (x, y);
    }

    /// <summary>Передаёт событие входа и при обрыве только перечитывает список.</summary>
    public async Task<BankLoginInputResult> SendLoginInputAsync(
        string subject,
        string providerId,
        long generationValue,
        Guid loginId,
        long seq,
        System.Text.Json.Nodes.JsonObject @event,
        CancellationToken cancellation = default)
    {
        await SetOwnerAsync(subject, cancellation);
        long entry = generation;
        try
        {
            return await client.SendLoginInputAsync(
                providerId, generationValue, loginId, seq, @event, cancellation);
        }
        catch (HttpRequestException)
        {
            await ReloadQuietlyAsync(subject, entry, cancellation);
            throw;
        }
    }

    /// <summary>Сохраняет пропуск первого приглашения и синхронизирует его при доступной сети.</summary>
    public async Task DismissAsync(string subject, CancellationToken cancellation = default)
    {
        await SetOwnerAsync(subject, cancellation);
        dismissed = true;
        pendingDismissal = true;
        long entry = generation;
        await SaveAsync(subject);
        if (entry != generation || owner != subject)
            return;
        try { await SyncDismissalAsync(cancellation); }
        catch (HttpRequestException) { /* Повторяет синхронизацию при следующем входе. */ }
    }

    /// <summary>Сбрасывает незавершённую загрузку экрана входа.</summary>
    public void ExitEntry()
    {
        Interlocked.Increment(ref generation);
        Current = null;
    }

    /// <summary>Немедленно очищает кэш владельца и отменяет запоздалые ответы.</summary>
    public async Task ClearSensitiveStateAsync(bool logout = false)
    {
        Interlocked.Increment(ref generation);
        Current = null;
        dismissed = false;
        pendingDismissal = false;
        inflight.Clear();
        if (logout && owner != null)
            await store.WriteAsync(Key(owner), null);
        owner = null;
    }

    private async Task MutateAsync(
        string subject, string providerId, Func<Task> action, CancellationToken cancellation)
    {
        await SetOwnerAsync(subject, cancellation);
        BeginMutation(providerId);
        long entry = generation;
        try
        {
            try { await action(); }
            catch (HttpRequestException)
            {
                await ReloadQuietlyAsync(subject, entry, cancellation);
                throw;
            }
        }
        finally
        {
            inflight.Remove(providerId);
            if (entry == generation && owner == subject && !cancellation.IsCancellationRequested)
            {
                var result = await client.ListAsync(cancellation);
                if (entry == generation && owner == subject)
                    Current = result;
            }
        }
    }

    private async Task<BankMutationReceipt> ConnectCurrentAsync(string providerId, CancellationToken cancellation)
    {
        var current = Current ?? throw new InvalidOperationException("Bank inventory is not loaded.");
        var link = RequireLink(current, providerId);
        if (link.Connected && current.Live)
            throw new InvalidOperationException("Это подключение уже добавлено.");
        return await client.ConnectAsync(providerId, link.Generation, cancellation);
    }

    private async Task DisconnectAndWaitAsync(string providerId, CancellationToken cancellation)
    {
        var current = Current ?? throw new InvalidOperationException("Bank inventory is not loaded.");
        var link = RequireLink(current, providerId);
        var receipt = await client.DisconnectAsync(providerId, link.Generation, cancellation);
        if (!current.Live || receipt.State == "absent")
            return;
        string? subject = owner ?? throw new OperationCanceledException();
        await WaitForStateAsync(subject, generation, providerId, "absent", cancellation);
    }

    private async Task<BankListResult> WaitForStateAsync(
        string subject,
        long entry,
        string providerId,
        string state,
        CancellationToken cancellation,
        TimeSpan? pollDelay = null) =>
        await WaitUntilAsync(subject, entry, providerId, value => value == state, cancellation, pollDelay);

    /// <summary>Перечитывает список до устойчивого состояния в пределах 15 секунд.</summary>
    private async Task<BankListResult> WaitUntilAsync(
        string subject,
        long entry,
        string providerId,
        Func<string, bool> ready,
        CancellationToken cancellation,
        TimeSpan? pollDelay = null)
    {
        TimeSpan delay = pollDelay ?? ConvergencePollDelay;
        for (int attempt = 0; attempt < ConvergenceAttempts; attempt++)
        {
            cancellation.ThrowIfCancellationRequested();
            var current = await ReloadAsync(subject, entry, cancellation);
            if (ready(RequireLink(current, providerId).State))
                return current;
            await Task.Delay(delay, cancellation);
        }

        throw new TimeoutException("Состояние поставщика не подтверждено.");
    }

    private async Task<BankListResult> ReloadAsync(string subject, long entry, CancellationToken cancellation)
    {
        var result = await client.ListAsync(cancellation);
        if (entry != generation || owner != subject)
            throw new OperationCanceledException(cancellation);
        Current = result;
        return result;
    }

    private async Task ReloadQuietlyAsync(string subject, long entry, CancellationToken cancellation)
    {
        try { await ReloadAsync(subject, entry, cancellation); }
        catch (Exception) { /* Неопределённый исход остаётся отдельным сообщением экрана. */ }
    }

    private async Task SyncDismissalAsync(CancellationToken cancellation)
    {
        if (!pendingDismissal)
            return;
        string? subject = owner;
        await client.DismissOnboardingAsync(cancellation);
        if (owner != subject)
            return;
        pendingDismissal = false;
        if (owner != null)
            await SaveAsync(owner);
    }

    private async Task SetOwnerAsync(string subject, CancellationToken cancellation)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);
        cancellation.ThrowIfCancellationRequested();
        if (owner == subject)
            return;
        long entry = Interlocked.Increment(ref generation);
        owner = null;
        Current = null;
        dismissed = false;
        pendingDismissal = false;
        inflight.Clear();
        var data = await store.ReadAsync(Key(subject));
        cancellation.ThrowIfCancellationRequested();
        if (entry != generation)
            throw new OperationCanceledException(cancellation);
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
        var state = new System.Text.Json.Nodes.JsonObject
        {
            ["Dismissed"] = dismissed,
            ["Pending"] = pendingDismissal
        };
        return store.WriteAsync(Key(subject), JsonSerializer.SerializeToUtf8Bytes(state, AccountJson.Default.JsonObject));
    }

    private void BeginMutation(string providerId)
    {
        if (!inflight.Add(providerId))
            throw new InvalidOperationException("Операция этого подключения уже выполняется.");
    }

    private static BankConnection RequireLink(BankListResult current, string providerId) =>
        current.Banks.Single(item => item.Bank.ProviderId == providerId);

    private static string Key(string subject) => "banks-onboarding:" + subject;
}
