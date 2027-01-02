namespace FinanceAI.Core.Account;

public enum UnlockDestination
{
    Locked,
    Ready,
    SignIn
}

/// <summary>Переводит экран после локальной разблокировки или запасного входа паролем.</summary>
public static class GateFlow
{
    public static UnlockDestination AfterBiometric(bool unlocked) =>
        unlocked ? UnlockDestination.Ready : UnlockDestination.Locked;

    public static UnlockDestination AfterPasswordFallback() => UnlockDestination.SignIn;
}

/// <summary>Хранит одноразовый grant и отвергает повтор или чужое действие.</summary>
public sealed class GrantBook
{
    public AccessGrant? Current { get; private set; }

    public void Issue(AccessGrant grant) => Current = grant;

    public bool Matches(string action) =>
        Current != null && Current.Action == action && Current.ExpiresAt > DateTimeOffset.UtcNow;

    /// <summary>Возвращает grant только для указанного действия и сразу очищает его.</summary>
    public AccessGrant Consume(string action)
    {
        if (!Matches(action))
            throw new InvalidOperationException("Grant is missing, expired, or bound to another action.");
        var grant = Current!;
        Current = null;
        return grant;
    }

    public void Clear() => Current = null;
}
