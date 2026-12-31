using System.Text.Json;
using FinanceAI.Core.Transport;

namespace FinanceAI.Core.Account;

public enum LockPhase
{
    Unlocked,
    Locked,
    Unlocking
}

/// <summary>Ведёт блокировку при уходе в фон и очищает чувствительное состояние экрана.</summary>
public sealed class LocalLock(IProtectedStore store, IBiometricAuthenticator biometric)
{
    private const string Slot = "local-lock";
    private readonly List<Action> clear = [];
    private LockPhase phase = LockPhase.Unlocked;

    public LockPhase Phase => phase;
    public bool IsLocked => phase != LockPhase.Unlocked;

    public void RegisterClear(Action action) => clear.Add(action);

    public async Task<bool> BiometricEnabledAsync()
    {
        if (await store.ReadAsync(Slot) is not { } data)
            return false;
        return JsonSerializer.Deserialize(data, AccountJson.Default.LockPreference)?.BiometricEnabled == true;
    }

    public Task SetBiometricAsync(bool enabled) =>
        store.WriteAsync(Slot, JsonSerializer.SerializeToUtf8Bytes(new LockPreference(enabled), AccountJson.Default.LockPreference));

    /// <summary>Прячет экран и стирает секреты ввода. Токены остаются в защищённом хранилище.</summary>
    public async Task LockAsync(SessionCoordinator session)
    {
        if (phase == LockPhase.Locked)
            return;
        phase = LockPhase.Locked;
        foreach (var action in clear)
            action();
        await session.LockAsync();
    }

    /// <summary>Снимает блокировку только после успеха ОС. Отмена оставляет экран закрытым.</summary>
    public async Task<bool> UnlockAsync(SessionCoordinator session, EnrollmentClient enrollment,
        CancellationToken cancellation)
    {
        if (phase == LockPhase.Unlocked)
            return true;
        phase = LockPhase.Unlocking;
        try
        {
            if (await BiometricEnabledAsync() && await biometric.IsAvailableAsync(cancellation))
            {
                var outcome = await biometric.UnlockAsync("Разблокируй Finance AI", cancellation);
                if (outcome != BiometricOutcome.Succeeded)
                {
                    phase = LockPhase.Locked;
                    return false;
                }
            }
            else
            {
                phase = LockPhase.Locked;
                return false;
            }

            await RestoreSessionAsync(session, enrollment, cancellation);
            phase = LockPhase.Unlocked;
            return true;
        }
        catch (OperationCanceledException)
        {
            phase = LockPhase.Locked;
            throw;
        }
        catch (Exception)
        {
            phase = LockPhase.Locked;
            return false;
        }
    }

    /// <summary>Переводит на повторный вход паролем, не сохраняя сам пароль.</summary>
    public async Task FallbackToPasswordAsync(SessionCoordinator session)
    {
        foreach (var action in clear)
            action();
        await session.LockAsync(true);
        phase = LockPhase.Unlocked;
    }

    public async Task RestoreSessionAsync(SessionCoordinator session, EnrollmentClient enrollment,
        CancellationToken cancellation)
    {
        if (await store.ReadAsync("session") is not { } data)
            return;
        var record = JsonSerializer.Deserialize(data, AccountJson.Default.SessionRecord)
            ?? throw new InvalidDataException();
        try
        {
            var api = await enrollment.OpenAsync(false);
            await session.StartAsync(record.Subject, api, new TokenPair(record.Access, record.Refresh));
        }
        catch (Exception)
        {
            await session.LockAsync(true);
            throw;
        }
        cancellation.ThrowIfCancellationRequested();
    }
}
