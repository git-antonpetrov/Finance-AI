using System.Text.Json.Nodes;
using FinanceAI.Core.Account;

namespace FinanceAI.Features.Account;

/// <summary>Показывает изолированный вход в банк или ввод токена Т-Инвестиций без сохранения секрета.</summary>
internal sealed class ProviderLoginView : ContentView
{
    internal const string Disclosure = BankClient.Disclosure;
    internal const string EmptyToken = "Введи токен Т-Инвестиций.";
    internal const string InvalidToken =
        "Токен должен содержать от 1 до 4096 ASCII-байт и соответствовать шаблону: латинские буквы, цифры, `.`, `_`, `~`, `+`, `/`, `-`, затем, при необходимости, только завершающие знаки `=`. Пробелы, переводы строк, NUL и другие символы недопустимы.";
    internal const string RejectedToken =
        "Т-Инвестиции отклонили токен. Проверь токен в личном кабинете и создай новый при необходимости.";

    private readonly VerticalStackLayout stack = AccountChrome.Column();
    private readonly Entry token = new()
    {
        IsPassword = true,
        Placeholder = "Вставь токен",
        MinimumHeightRequest = 52,
        MinimumWidthRequest = 48
    };
    private readonly Entry typed = AccountChrome.Field("Ввод для банка");
    private readonly Image frame = new() { Aspect = Aspect.AspectFit, HeightRequest = 320 };
    private readonly Label origin = AccountChrome.Text("", 16, "Ink");
    private readonly Label status = AccountChrome.Text("", 16, "Muted");
    private readonly Label error = AccountChrome.Text("", 16, "Ink");
    private CancellationTokenSource? poll;
    private AccountWorkspace? workspace;
    private string? owner;
    private string? providerId;
    private long generation;
    private Guid loginId;
    private long seq;
    private int viewGeneration;
    private bool replaceMode;

    /// <summary>Сообщает экрану банков, что опрос кадра завершён.</summary>
    internal event Action<string>? LoginEnded;

    /// <summary>Создаёт закрытое поле токена и подписывается на очистку блокировки снаружи.</summary>
    public ProviderLoginView()
    {
        SemanticProperties.SetDescription(token, "Токен API Т-Инвестиции");
        SemanticProperties.SetDescription(frame, "Кадр входа в банк");
        var tap = new TapGestureRecognizer();
        tap.Tapped += OnFrameTapped;
        frame.GestureRecognizers.Add(tap);
        Content = stack;
        Clear();
    }

    internal string Value => token.Text ?? string.Empty;
    internal bool IsActive => providerId != null;
    internal bool TokenMode => providerId == "tinvest_mcp";
    internal bool ReplaceMode => replaceMode;

    /// <summary>Открывает ввод токена для подключения или замены.</summary>
    public void ShowToken(string subject, bool replace)
    {
        Clear();
        owner = subject;
        providerId = "tinvest_mcp";
        replaceMode = replace;
        RenderToken();
    }

    /// <summary>Показывает локальную ошибку проверки токена на том же экране.</summary>
    public void ShowError(string message) => error.Text = message;

    /// <summary>Открывает удалённый вход и начинает опрос кадров.</summary>
    public async Task ShowLoginAsync(
        AccountWorkspace workspace, string subject, BankConnection bank, CancellationToken cancellation)
    {
        Clear();
        this.workspace = workspace;
        owner = subject;
        providerId = bank.Bank.ProviderId;
        generation = bank.Generation;
        int entry = viewGeneration;
        stack.Add(AccountChrome.Title($"Вход в «{bank.Bank.Name}»"));
        stack.Add(AccountChrome.Text(Disclosure, 16, "Muted"));
        stack.Add(AccountChrome.Text("Сервер обрабатывает ввод владельца только на время текущего шага.", 16, "Muted"));
        stack.Add(origin);
        stack.Add(frame);
        stack.Add(status);
        stack.Add(typed);
        stack.Add(error);
        try
        {
            var session = await workspace.Banks.StartLoginAsync(subject, providerId, cancellation);
            if (entry != viewGeneration)
                return;
            loginId = session.LoginId;
            poll = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            _ = PollAsync(workspace, entry, poll.Token);
        }
        catch (Exception)
        {
            if (entry != viewGeneration)
                return;
            error.Text = "Результат пока неизвестен.";
        }
    }

    /// <summary>Проверяет токен локально и возвращает значение только при успехе.</summary>
    public bool TryReadToken(out string value, out string message)
    {
        value = token.Text ?? string.Empty;
        if (value.Length == 0)
        {
            message = EmptyToken;
            return false;
        }

        if (!BankClient.IsValidToken(value))
        {
            message = InvalidToken;
            return false;
        }

        message = "";
        return true;
    }

    /// <summary>Переводит касание отображаемого кадра в координаты сервера.</summary>
    internal static (int X, int Y)? MapFrameTap(double tapX, double tapY, double viewWidth, double viewHeight) =>
        BankCoordinator.MapFrameTap(tapX, tapY, viewWidth, viewHeight);

    /// <summary>Отправляет касание по кадру, если вход ещё активен.</summary>
    public async Task TapAsync(AccountWorkspace workspace, int x, int y)
    {
        if (providerId is null || owner is null || loginId == Guid.Empty)
            return;
        await SendAsync(workspace, new JsonObject { ["type"] = "tap", ["x"] = x, ["y"] = y });
    }

    /// <summary>Стирает токен, кадры, поля, ошибки и останавливает опрос.</summary>
    public void Clear()
    {
        viewGeneration++;
        poll?.Cancel();
        poll?.Dispose();
        poll = null;
        token.Text = string.Empty;
        typed.Text = string.Empty;
        origin.Text = string.Empty;
        status.Text = string.Empty;
        error.Text = string.Empty;
        frame.Source = null;
        workspace = null;
        owner = null;
        providerId = null;
        generation = 0;
        loginId = Guid.Empty;
        seq = 0;
        replaceMode = false;
        stack.Clear();
        SemanticProperties.SetDescription(token, "Токен API Т-Инвестиции");
        SemanticProperties.SetHint(token, null);
    }

    private void RenderToken()
    {
        stack.Clear();
        stack.Add(AccountChrome.Title(replaceMode ? "Заменить токен Т-Инвестиции" : "Подключить Т-Инвестиции"));
        if (!replaceMode)
        {
            stack.Add(AccountChrome.Text(
                "Подключи Т-Инвестиции через API-токен, созданный в личном кабинете Т-Инвестиций. Права токена выбираются там при создании.",
                16, "Ink"));
            stack.Add(AccountChrome.Text(
                "Создай токен в личном кабинете Т-Инвестиций в разделе API / MCP. Для просмотра выбери права только для чтения. Торговые права включай только если понимаешь риск операций.",
                16, "Muted"));
        }
        else
        {
            stack.Add(AccountChrome.Text(
                "Сначала удаляется текущее подключение. Если повторное подключение не удастся, прежний токен останется недоступен.",
                16, "Ink"));
        }

        stack.Add(AccountChrome.Text(BankClient.InvestDisclosure, 16, "Muted"));
        stack.Add(AccountChrome.Text("Права токена выбираются в кабинете Т-Инвестиций.", 16, "Muted"));
        stack.Add(token);
        stack.Add(error);
    }

    /// <summary>Читает кадры, пока вход активен, и останавливается на конечном состоянии или 410.</summary>
    private async Task PollAsync(AccountWorkspace workspace, int entry, CancellationToken cancellation)
    {
        while (!cancellation.IsCancellationRequested && entry == viewGeneration && providerId != null)
        {
            try
            {
                var snapshot = await workspace.Banks.ReadLoginFrameAsync(
                    providerId, generation, loginId, cancellation);
                if (entry != viewGeneration)
                    return;
                seq = snapshot.Seq;
                origin.Text = snapshot.Origin;
                status.Text = BankClient.StatusLabel(snapshot.State);
                if (snapshot.Frame is { Length: > 0 } pixels)
                {
                    byte[] bytes = Convert.FromBase64String(pixels);
                    frame.Source = ImageSource.FromStream(() => new MemoryStream(bytes));
                }
                else
                    frame.Source = null;
                if (BankCoordinator.StopsLoginFramePoll(snapshot.State))
                {
                    LoginEnded?.Invoke(snapshot.State);
                    return;
                }
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (AccountFault fault) when (BankCoordinator.IsExpiredLoginFault(fault))
            {
                if (entry != viewGeneration)
                    return;
                LoginEnded?.Invoke("login_expired");
                return;
            }
            catch (Exception)
            {
                if (entry != viewGeneration)
                    return;
                error.Text = "Результат пока неизвестен.";
            }

            try { await Task.Delay(400, cancellation); }
            catch (OperationCanceledException) { return; }
        }
    }

    /// <summary>Отправляет касание, если точка попала в отображаемый кадр.</summary>
    private async void OnFrameTapped(object? _, TappedEventArgs e)
    {
        if (workspace is null || providerId is null)
            return;
        Point? point = e.GetPosition(frame);
        if (point is null)
            return;
        if (MapFrameTap(point.Value.X, point.Value.Y, frame.Width, frame.Height) is not { } mapped)
            return;
        await TapAsync(workspace, mapped.X, mapped.Y);
    }

    private async Task SendAsync(AccountWorkspace workspace, JsonObject @event)
    {
        if (providerId is null || owner is null)
            return;
        int entry = viewGeneration;
        try
        {
            var result = await workspace.Banks.SendLoginInputAsync(
                owner, providerId, generation, loginId, seq, @event, workspace.CeremonyToken);
            if (entry != viewGeneration)
                return;
            seq = result.Seq;
            status.Text = BankClient.StatusLabel(result.State);
            typed.Text = string.Empty;
        }
        catch (Exception)
        {
            if (entry != viewGeneration)
                return;
            typed.Text = string.Empty;
            error.Text = "Результат пока неизвестен.";
        }
    }

    /// <summary>Передаёт набранный текст как одно событие входа.</summary>
    public Task SubmitTypedAsync(AccountWorkspace workspace)
    {
        string text = typed.Text ?? string.Empty;
        typed.Text = string.Empty;
        if (text.Length is < 1 or > 512)
            return Task.CompletedTask;
        return SendAsync(workspace, new JsonObject { ["type"] = "text", ["text"] = text });
    }

    /// <summary>Отправляет Enter или отмену входа.</summary>
    public Task SendControlAsync(AccountWorkspace workspace, string type) =>
        SendAsync(workspace, new JsonObject { ["type"] = type });
}
