using System.Net;
using System.Text;
using FinanceAI.Core.Account;
using FinanceAI.Core.Transport;
using Xunit;

namespace FinanceAI.Tests;

/// <summary>Проверяет живой контракт пяти поставщиков, повтор запросов и границы сеанса.</summary>
public sealed class BankTests
{
    private const string Disclosure =
        "Пароль и код из СМС не сохраняются и не передаются модели; на сервере в изолированном профиле хранится только зашифрованная браузерная сессия банка, которую можно удалить в любой момент.";

    /// <summary>Создаёт синтетическую авторизованную сессию.</summary>
    private static async Task<BankClient> ClientAsync(MemoryStore store, Func<HttpRequestMessage, Task<HttpResponseMessage>> send,
        string subject = "owner")
    {
        var api = new UserApi(new Stub(send), new Uri("https://user.invalid"), false);
        var session = new SessionCoordinator(store, new RequestJournal(store));
        await session.StartAsync(subject, api, new TokenPair("access", "refresh"));
        return new BankClient(session);
    }

    /// <summary>Формирует успешный ответ сервера с заданным JSON.</summary>
    private static Task<HttpResponseMessage> Reply(string json, HttpStatusCode status = HttpStatusCode.OK) =>
        Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") });

    /// <summary>Собирает живой список пяти поставщиков.</summary>
    private static string LiveList(bool prompt = true, bool entitlements = false,
        string tbank = "absent", string sber = "absent", string alfa = "absent", string vtb = "absent",
        string invest = "absent", long generation = 0)
    {
        string Item(string id, string label, string kind, string state) =>
            "{\"provider_id\":\"" + id + "\",\"label\":\"" + label + "\",\"kind\":\"" + kind +
            "\",\"state\":\"" + state + "\",\"generation\":" + generation +
            ",\"expires_at\":null}";
        return "{\"providers\":[" +
            Item("tbank_web", "Т-Банк", "browser", tbank) + "," +
            Item("sber_web", "Сбер", "browser", sber) + "," +
            Item("alfa_web", "Альфа-Банк", "browser", alfa) + "," +
            Item("vtb_web", "ВТБ", "browser", vtb) + "," +
            Item("tinvest_mcp", "Т-Инвестиции", "mcp", invest) +
            "],\"prompt_first_bank\":" + (prompt ? "true" : "false") +
            ",\"entitlements_ready\":" + (entitlements ? "true" : "false") + "}";
    }

    /// <summary>Проверяет пять вариантов и повтор чтения после обрыва с тем же идентификатором.</summary>
    [Fact]
    public async Task EmptyInventoryUsesCanonicalCatalogAndStableRequestIdOnTransportRetry()
    {
        var ids = new List<Guid>();
        var client = await ClientAsync(new(), request =>
        {
            Assert.EndsWith("/banks/live/list", request.RequestUri!.AbsolutePath);
            ids.Add(Guid.Parse(request.Headers.GetValues("X-Request-ID").Single()));
            if (ids.Count == 1) throw new HttpRequestException();
            return Reply(LiveList());
        });
        var result = await client.ListAsync();
        Assert.Equal(2, ids.Count);
        Assert.Equal(ids[0], ids[1]);
        Assert.True(result.PromptFirstBank);
        Assert.True(result.Live);
        Assert.All(result.Banks, bank => Assert.False(bank.Connected));
        Assert.Equal(["Т-Банк", "Сбер", "Альфа-Банк", "ВТБ", "Т-Инвестиции"], result.Banks.Select(x => x.Bank.Name));
        Assert.Equal(["tbank_web", "sber_web", "alfa_web", "vtb_web", "tinvest_mcp"], result.Banks.Select(x => x.Bank.ProviderId));
    }

    /// <summary>Проверяет порядок каталога при ответе с подключёнными поставщиками.</summary>
    [Fact]
    public async Task SavedBanksAreOrderedAndExcludedFromAvailableChoices()
    {
        var client = await ClientAsync(new(), _ => Reply(LiveList(false, sber: "ready", vtb: "saved", generation: 2)));
        var result = await client.ListAsync();
        Assert.False(result.PromptFirstBank);
        Assert.Equal(["Сбер", "ВТБ"], result.Banks.Where(x => x.Connected).Select(x => x.Bank.Name));
        Assert.Equal(["Т-Банк", "Альфа-Банк", "Т-Инвестиции"], result.Banks.Where(x => !x.Connected).Select(x => x.Bank.Name));
    }

    /// <summary>Отклоняет неизвестные, повторные или противоречивые записи живого списка.</summary>
    [Theory]
    [InlineData("duplicate")]
    [InlineData("extra")]
    [InlineData("unknown")]
    [InlineData("label")]
    [InlineData("state")]
    public async Task InvalidInventoryIsRejected(string kind)
    {
        string json = kind switch
        {
            "duplicate" => LiveList().Replace("vtb_web", "sber_web"),
            "extra" => LiveList()[..^1] + ",\"scope\":\"read\"}",
            "unknown" => LiveList().Replace("sber_web", "evil_web"),
            "label" => LiveList().Replace("\"Сбер\"", "\"sber_web\""),
            _ => LiveList().Replace("\"absent\"", "\"unknown\"")
        };
        var client = await ClientAsync(new(), _ => Reply(json));
        await Assert.ThrowsAsync<InvalidDataException>(() => client.ListAsync());
    }

    /// <summary>Проверяет квитанцию первого выбора без лишней загрузки и повторной записи.</summary>
    [Theory]
    [InlineData("sber_web", true)]
    [InlineData("vtb_web", false)]
    public async Task FirstChoiceRequiresMatchingReceipt(string returnedId, bool accepted)
    {
        var store = new MemoryStore();
        var calls = new List<string>();
        var client = await ClientAsync(store, async request =>
        {
            calls.Add(request.RequestUri!.AbsolutePath);
            if (calls.Count == 1) return await Reply(LiveList());
            Assert.Equal("""{"provider_id":"sber_web","generation":0}""", await request.Content!.ReadAsStringAsync());
            return await Reply(
                "{\"provider_id\":\"" + returnedId + "\",\"generation\":1,\"state\":\"login_required\"}",
                HttpStatusCode.Accepted);
        });
        var coordinator = new BankCoordinator(client, store);
        await coordinator.LoadAsync("owner");
        var save = coordinator.SaveFirstAsync("owner", "sber_web", default);
        if (accepted) await save;
        else await Assert.ThrowsAsync<InvalidDataException>(() => save);
        Assert.Equal(["/user/v1/banks/live/list", "/user/v1/banks/live/connect"], calls);
    }

    /// <summary>Не возвращает данные завершённого входа после запоздалого ответа.</summary>
    [Fact]
    public async Task ExitInvalidatesPendingLoad()
    {
        var store = new MemoryStore();
        var pending = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var client = await ClientAsync(store, _ => { started.SetResult(); return pending.Task; });
        var coordinator = new BankCoordinator(client, store);
        var load = coordinator.LoadAsync("owner");
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        coordinator.ExitEntry();
        pending.SetResult(await Reply(LiveList()));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => load);
        Assert.Null(coordinator.Current);
    }

    /// <summary>Синхронизирует пропуск только при следующем входе того же владельца.</summary>
    [Fact]
    public async Task OfflineSkipSyncsOnceForSameOwner()
    {
        var store = new MemoryStore();
        var offline = await ClientAsync(store, _ => throw new HttpRequestException());
        await new BankCoordinator(offline, store).DismissAsync("owner");
        int dismissals = 0;
        Task<HttpResponseMessage> Send(HttpRequestMessage request)
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/list")) return Reply(LiveList());
            Assert.EndsWith("/onboarding/dismiss", request.RequestUri.AbsolutePath);
            dismissals++;
            return Reply("""{"prompt_first_bank":false}""");
        }
        var other = new BankCoordinator(await ClientAsync(store, Send, "other"), store);
        await other.LoadAsync("other");
        Assert.False(other.Dismissed);
        Assert.Equal(0, dismissals);
        var client = await ClientAsync(store, Send);
        for (int attempt = 0; attempt < 2; attempt++)
        {
            var coordinator = new BankCoordinator(client, store);
            await coordinator.LoadAsync("owner");
            Assert.True(coordinator.Dismissed);
            Assert.Equal(1, dismissals);
        }
    }

    /// <summary>Падает на совместимый список только после 404 живого маршрута.</summary>
    [Fact]
    public async Task LiveListFallsBackToLegacyOnlyOnNotFound()
    {
        var paths = new List<string>();
        var client = await ClientAsync(new(), request =>
        {
            paths.Add(request.RequestUri!.AbsolutePath);
            if (paths.Count == 1)
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound)
                {
                    Content = new StringContent("""{"detail":"missing"}""")
                });
            return Reply("""{"banks":[{"provider_id":"sber_web","label":"Сбер","status":"saved"}],"prompt_first_bank":false}""");
        });
        var result = await client.ListAsync();
        Assert.Equal(["/user/v1/banks/live/list", "/user/v1/banks/list"], paths);
        Assert.False(result.Live);
        Assert.Equal("saved", result.Banks.Single(x => x.Bank.ProviderId == "sber_web").State);
        Assert.False(result.Banks.Single(x => x.Bank.ProviderId == "tinvest_mcp").Connected);
    }

    /// <summary>Проверяет локальный формат токена на границах длины и запрещённых символах.</summary>
    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("a", true)]
    [InlineData("abc=", true)]
    [InlineData("=", false)]
    [InlineData("ab=c", false)]
    [InlineData("токен", false)]
    [InlineData("ab c", false)]
    [InlineData("ab\nc", false)]
    public void TokenValidationRejectsUnsafeValues(string? token, bool valid) =>
        Assert.Equal(valid, BankClient.IsValidToken(token));

    /// <summary>Принимает 4096 ASCII-байт и отвергает 4097.</summary>
    [Fact]
    public void TokenValidationHonorsByteBounds()
    {
        Assert.True(BankClient.IsValidToken(new string('a', 4096)));
        Assert.False(BankClient.IsValidToken(new string('a', 4097)));
        Assert.False(BankClient.IsValidToken("a\0b"));
    }

    /// <summary>Не повторяет отправку токена после обрыва и не кладёт секрет в журнал.</summary>
    [Fact]
    public async Task TokenSubmitIsNotRetriedAndLeavesNoPlaintextInJournal()
    {
        int calls = 0;
        var store = new MemoryStore();
        var client = await ClientAsync(store, request =>
        {
            calls++;
            Assert.EndsWith("/banks/live/token", request.RequestUri!.AbsolutePath);
            throw new HttpRequestException();
        });
        await Assert.ThrowsAsync<HttpRequestException>(() => client.SubmitTokenAsync(2, "fresh-token", default));
        Assert.Equal(1, calls);
        Assert.Null(await store.ReadAsync("pending-message"));
        var journal = await store.ReadAsync("session");
        Assert.DoesNotContain("fresh-token", Encoding.UTF8.GetString(journal ?? []));
    }

    /// <summary>Не повторяет событие входа после неоднозначного ответа.</summary>
    [Fact]
    public async Task LoginInputIsNotRetriedOnTransportFailure()
    {
        int calls = 0;
        var client = await ClientAsync(new(), _ =>
        {
            calls++;
            throw new HttpRequestException();
        });
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            client.SendLoginInputAsync("sber_web", 1, Guid.NewGuid(), 1, new() { ["type"] = "enter" }));
        Assert.Equal(1, calls);
    }

    /// <summary>Сопоставляет все канонические состояния с русскими подписями.</summary>
    [Theory]
    [InlineData("ready", "Готово")]
    [InlineData("login_required", "Требуется вход в банк")]
    [InlineData("auth_required", "Требуется вход в банк")]
    [InlineData("token_required", "Требуется токен")]
    [InlineData("verifying", "Подключается…")]
    [InlineData("publishing", "Подключается…")]
    [InlineData("revoking", "Отключается…")]
    [InlineData("saved", "Сохранён")]
    [InlineData("unavailable", "Недоступен")]
    [InlineData("absent", "")]
    public void CanonicalStatesHaveExactRussianLabels(string state, string label) =>
        Assert.Equal(label, BankClient.StatusLabel(state));

    /// <summary>Отмена замены не вызывает disconnect, connect или token.</summary>
    [Fact]
    public async Task CancelledReplacementSendsNothing()
    {
        var paths = new List<string>();
        var store = new MemoryStore();
        var client = await ClientAsync(store, request =>
        {
            paths.Add(request.RequestUri!.AbsolutePath);
            return Reply(LiveList(false, invest: "ready", generation: 3));
        });
        var coordinator = new BankCoordinator(client, store);
        await coordinator.LoadAsync("owner");
        Assert.Equal(["/user/v1/banks/live/list"], paths);
    }

    /// <summary>Замена ждёт absent, подключает новое поколение и не откатывает старый токен.</summary>
    [Fact]
    public async Task ReplacementDisconnectsThenReconnectsWithoutRollback()
    {
        var paths = new List<string>();
        string invest = "ready";
        long generation = 3;
        var store = new MemoryStore();
        var client = await ClientAsync(store, async request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            paths.Add(path);
            if (path.EndsWith("/list"))
                return await Reply(LiveList(false, invest: invest, generation: generation));
            if (path.EndsWith("/disconnect"))
            {
                invest = "absent";
                generation = 4;
                return await Reply("""{"provider_id":"tinvest_mcp","generation":4,"state":"revoking"}""", HttpStatusCode.Accepted);
            }

            if (path.EndsWith("/connect"))
            {
                invest = "token_required";
                generation = 5;
                return await Reply("""{"provider_id":"tinvest_mcp","generation":5,"state":"token_required"}""", HttpStatusCode.Accepted);
            }

            throw new InvalidOperationException(path);
        });
        var coordinator = new BankCoordinator(client, store);
        await coordinator.LoadAsync("owner");
        var link = await coordinator.ReplaceTokenAsync("owner");
        Assert.Equal("token_required", link.State);
        Assert.Equal(5, link.Generation);
        Assert.Contains("/user/v1/banks/live/disconnect", paths);
        Assert.Contains("/user/v1/banks/live/connect", paths);
        Assert.DoesNotContain("/user/v1/banks/live/token", paths);
        Assert.True(paths.IndexOf("/user/v1/banks/live/disconnect") < paths.IndexOf("/user/v1/banks/live/connect"));
    }

    /// <summary>После потерянного ответа токена перечитывает список и не отправляет секрет снова.</summary>
    [Fact]
    public async Task LostTokenResponseReloadsWithoutResubmit()
    {
        int tokens = 0;
        int lists = 0;
        var store = new MemoryStore();
        var client = await ClientAsync(store, request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path.EndsWith("/list"))
            {
                lists++;
                return Reply(LiveList(false, invest: lists == 1 ? "token_required" : "verifying", generation: 2));
            }

            if (path.EndsWith("/token"))
            {
                tokens++;
                throw new HttpRequestException();
            }

            throw new InvalidOperationException(path);
        });
        var coordinator = new BankCoordinator(client, store);
        await coordinator.LoadAsync("owner");
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            coordinator.SubmitTokenAsync("owner", 2, "fresh-token"));
        Assert.Equal(1, tokens);
        Assert.True(lists >= 2);
        Assert.Equal("verifying", coordinator.Current!.Banks.Single(x => x.Bank.ProviderId == "tinvest_mcp").State);
    }

    /// <summary>Неуспешная замена оставляет прежний токен недоступным.</summary>
    [Fact]
    public async Task FailedReplacementLeavesOldTokenUnavailable()
    {
        string invest = "token_required";
        var store = new MemoryStore();
        var client = await ClientAsync(store, request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path.EndsWith("/list"))
                return Reply(LiveList(false, invest: invest, generation: 6));
            if (path.EndsWith("/token"))
            {
                invest = "unavailable";
                return Reply("""{"provider_id":"tinvest_mcp","generation":6,"state":"verifying"}""", HttpStatusCode.Accepted);
            }

            throw new InvalidOperationException(path);
        });
        var coordinator = new BankCoordinator(client, store);
        await coordinator.LoadAsync("owner");
        var result = await coordinator.SubmitTokenAsync("owner", 6, "fresh-token");
        Assert.Equal("unavailable", result.State);
        Assert.NotEqual("ready", coordinator.Current!.Banks.Single(x => x.Bank.ProviderId == "tinvest_mcp").State);
    }

    /// <summary>Повторное подключение после удаления использует новое поколение.</summary>
    [Fact]
    public async Task ReconnectAfterRemovalUsesFreshGeneration()
    {
        string state = "ready";
        long generation = 2;
        var bodies = new List<string>();
        var store = new MemoryStore();
        var client = await ClientAsync(store, async request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path.EndsWith("/list"))
                return await Reply(LiveList(false, sber: state, generation: generation));
            bodies.Add(await request.Content!.ReadAsStringAsync());
            if (path.EndsWith("/disconnect"))
            {
                state = "absent";
                generation = 3;
                return await Reply("""{"provider_id":"sber_web","generation":3,"state":"absent"}""");
            }

            state = "login_required";
            generation = 4;
            return await Reply("""{"provider_id":"sber_web","generation":4,"state":"login_required"}""", HttpStatusCode.Accepted);
        });
        var coordinator = new BankCoordinator(client, store);
        await coordinator.LoadAsync("owner");
        await coordinator.RemoveAsync("owner", "sber_web");
        await coordinator.AddAsync("owner", "sber_web");
        Assert.Contains("\"generation\":2", bodies[0]);
        Assert.Contains("\"generation\":3", bodies[1]);
    }

    /// <summary>Смена владельца очищает кэш предыдущего субъекта.</summary>
    [Fact]
    public async Task OwnerSwitchClearsCachedInventory()
    {
        var store = new MemoryStore();
        var client = await ClientAsync(store, _ => Reply(LiveList(false, sber: "ready", generation: 1)));
        var coordinator = new BankCoordinator(client, store);
        await coordinator.LoadAsync("owner");
        Assert.NotNull(coordinator.Current);
        await coordinator.ClearSensitiveStateAsync();
        Assert.Null(coordinator.Current);
        Assert.Null(coordinator.Owner);
    }

    /// <summary>Проверяет раскрытие, подписи и отсутствие сводки прав в исходниках экранов.</summary>
    [Fact]
    public void ViewsKeepExactDisclosureLabelsAndNoScopeBadge()
    {
        string root = RepoRoot();
        string bank = File.ReadAllText(Path.Combine(root, "src/user/client/Features/Account/BankView.cs"));
        string login = File.ReadAllText(Path.Combine(root, "src/user/client/Features/Account/ProviderLoginView.cs"));
        string settings = File.ReadAllText(Path.Combine(root, "src/user/client/Features/Account/SettingsView.cs"));
        string activity = File.ReadAllText(Path.Combine(root, "src/user/client/Platforms/Android/MainActivity.cs"));
        Assert.Contains("BankClient.Disclosure", bank);
        Assert.Contains(Disclosure, File.ReadAllText(Path.Combine(root, "src/user/client/Core/Account/BankClient.cs")));
        Assert.Contains("Disclosure", login);
        Assert.Contains("Банки и инвестиции", settings);
        Assert.DoesNotContain("scope", bank, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("scope", login, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("MinimumWidthRequest = 48", bank);
        Assert.Contains("FLAG_SECURE", activity.Replace("WindowManagerFlags.Secure", "FLAG_SECURE"));
        Assert.Contains("OnPause", activity);
        Assert.Equal(BankClient.Disclosure, Disclosure);
    }

    /// <summary>Останавливает опрос кадра на публикации и на истёкшем входе.</summary>
    [Theory]
    [InlineData("verifying")]
    [InlineData("publishing")]
    [InlineData("ready")]
    [InlineData("unavailable")]
    public void LoginFramePollStopsOnSettlingStates(string state)
    {
        Assert.True(BankCoordinator.StopsLoginFramePoll(state));
        Assert.False(BankCoordinator.StopsLoginFramePoll("login_required"));
        string login = File.ReadAllText(Path.Combine(RepoRoot(), "src/user/client/Features/Account/ProviderLoginView.cs"));
        Assert.Contains("StopsLoginFramePoll(snapshot.State)", login);
        Assert.Contains("LoginEnded?.Invoke(snapshot.State)", login);
        Assert.Contains("IsExpiredLoginFault(fault)", login);
        Assert.Contains("LoginEnded?.Invoke(\"login_expired\")", login);
        Assert.DoesNotContain("if (snapshot.State is \"ready\" or \"unavailable\")", login);
        int expired = login.IndexOf("IsExpiredLoginFault", StringComparison.Ordinal);
        int generic = login.IndexOf("catch (Exception)", expired, StringComparison.Ordinal);
        Assert.True(expired >= 0 && generic > expired);
        Assert.Contains("return;", login[expired..generic]);
    }

    /// <summary>Распознаёт 410 login_expired и не продолжает опрос.</summary>
    [Fact]
    public void ExpiredLoginFaultStopsPollWithoutRetry()
    {
        Assert.True(BankCoordinator.IsExpiredLoginFault(new AccountFault(410, "login_expired")));
        Assert.True(BankCoordinator.IsExpiredLoginFault(new AccountFault(409, "login_expired")));
        Assert.False(BankCoordinator.IsExpiredLoginFault(new AccountFault(503, "unavailable")));
        Assert.True(BankCoordinator.ReturnsFromLoginFrame("verifying"));
        Assert.True(BankCoordinator.ReturnsFromLoginFrame("publishing"));
        Assert.True(BankCoordinator.ReturnsFromLoginFrame("ready"));
        Assert.False(BankCoordinator.ReturnsFromLoginFrame("unavailable"));
        string bank = File.ReadAllText(Path.Combine(RepoRoot(), "src/user/client/Features/Account/BankView.cs"));
        Assert.Contains("WaitUntilLoginSettledAsync", bank);
        Assert.Contains("login.LoginEnded += OnLoginEnded", bank);
    }

    /// <summary>Переводит касание AspectFit в кадр 720×1280 и отвергает поля и нулевой размер.</summary>
    [Theory]
    [InlineData(160, 160, 320, 320, 360, 640)]
    [InlineData(0, 0, 720, 1280, 0, 0)]
    [InlineData(719, 1279, 720, 1280, 719, 1279)]
    [InlineData(360, 640, 720, 1280, 360, 640)]
    public void MapFrameTapConvertsAspectFitPoint(
        double tapX, double tapY, double viewWidth, double viewHeight, int expectedX, int expectedY)
    {
        var mapped = BankCoordinator.MapFrameTap(tapX, tapY, viewWidth, viewHeight);
        Assert.Equal((expectedX, expectedY), mapped);
        Assert.InRange(mapped!.Value.X, 0, 719);
        Assert.InRange(mapped.Value.Y, 0, 1279);
    }

    /// <summary>Отвергает касание вне кадра и представление нулевого размера.</summary>
    [Theory]
    [InlineData(10, 10, 0, 320)]
    [InlineData(10, 10, 320, 0)]
    [InlineData(10, 10, -1, 320)]
    [InlineData(10, 160, 320, 320)]
    [InlineData(310, 160, 320, 320)]
    [InlineData(-1, 10, 720, 1280)]
    [InlineData(720, 10, 720, 1280)]
    public void MapFrameTapRejectsLetterboxAndEmptyView(
        double tapX, double tapY, double viewWidth, double viewHeight) =>
        Assert.Null(BankCoordinator.MapFrameTap(tapX, tapY, viewWidth, viewHeight));

    /// <summary>Кадр входа принимает касание и переводит его через MapFrameTap.</summary>
    [Fact]
    public void LoginFrameWiresTapGestureRecognizer()
    {
        string login = File.ReadAllText(Path.Combine(RepoRoot(), "src/user/client/Features/Account/ProviderLoginView.cs"));
        Assert.Contains("TapGestureRecognizer", login);
        Assert.Contains("frame.GestureRecognizers.Add(tap)", login);
        Assert.Contains("e.GetPosition(frame)", login);
        Assert.Contains("MapFrameTap(point.Value.X, point.Value.Y, frame.Width, frame.Height)", login);
        Assert.Contains("TapAsync(workspace, mapped.X, mapped.Y)", login);
        Assert.Contains("BankCoordinator.MapFrameTap", login);
    }

    /// <summary>Бюджет сверки покрывает не меньше 15 секунд с паузой от 500 мс.</summary>
    [Fact]
    public void CoordinatorPollBudgetCoversPublisherInterval()
    {
        Assert.True(BankCoordinator.ConvergenceAttempts * BankCoordinator.ConvergencePollDelay.TotalMilliseconds >= 15000);
        Assert.True(BankCoordinator.ConvergencePollDelay >= TimeSpan.FromMilliseconds(500));
        string coordinator = File.ReadAllText(Path.Combine(RepoRoot(), "src/user/client/Core/Account/BankCoordinator.cs"));
        Assert.Contains("pollDelay ?? ConvergencePollDelay", coordinator);
        Assert.Contains("attempt < ConvergenceAttempts", coordinator);
        Assert.DoesNotContain("attempt < 40", coordinator);
        Assert.DoesNotContain("Task.Delay(50", coordinator);
    }

    /// <summary>После токена состояния absent и token_required считаются отказом брокера.</summary>
    [Theory]
    [InlineData("absent")]
    [InlineData("token_required")]
    public async Task SubmitTokenTreatsRejectedBrokerStatesAsTerminal(string settled)
    {
        string invest = "token_required";
        var store = new MemoryStore();
        var client = await ClientAsync(store, request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path.EndsWith("/list"))
                return Reply(LiveList(false, invest: invest, generation: 6));
            if (path.EndsWith("/token"))
            {
                invest = settled;
                return Reply("""{"provider_id":"tinvest_mcp","generation":6,"state":"verifying"}""", HttpStatusCode.Accepted);
            }

            throw new InvalidOperationException(path);
        });
        var coordinator = new BankCoordinator(client, store);
        await coordinator.LoadAsync("owner");
        var result = await coordinator.SubmitTokenAsync(
            "owner", 6, "fresh-token", default, TimeSpan.FromMilliseconds(1));
        Assert.Equal(settled, result.State);
        string bank = File.ReadAllText(Path.Combine(RepoRoot(), "src/user/client/Features/Account/BankView.cs"));
        Assert.Contains("result.State is \"token_required\" or \"absent\"", bank);
        Assert.Contains("ProviderLoginView.RejectedToken", bank);
        Assert.Contains("Т-Инвестиции временно недоступны", bank);
        Assert.Contains("login.ShowError(message)", bank);
        Assert.DoesNotContain("error = message;", bank);
    }

    /// <summary>На подтверждении браузерного банка остаётся только банковское раскрытие.</summary>
    [Fact]
    public void BrowserReviewShowsOnlyBankDisclosure()
    {
        string bank = File.ReadAllText(Path.Combine(RepoRoot(), "src/user/client/Features/Account/BankView.cs"));
        int review = bank.IndexOf("private void RenderReview", StringComparison.Ordinal);
        int privacy = bank.IndexOf("private void AddPrivacy", StringComparison.Ordinal);
        Assert.True(review >= 0 && privacy > review);
        string body = bank[review..privacy];
        Assert.Contains("BankClient.InvestDisclosure", body);
        Assert.Contains("BankClient.Disclosure", body);
        Assert.DoesNotContain("AddPrivacy();", body);
    }

    /// <summary>Сбрасывает подтверждение после истечения входа и сразу завершает ожидание на absent.</summary>
    [Fact]
    public async Task ExpiredLoginClearsReviewAndAbsentSettlesImmediately()
    {
        string bank = File.ReadAllText(Path.Combine(RepoRoot(), "src/user/client/Features/Account/BankView.cs"));
        int finish = bank.IndexOf("private async Task FinishLoginAsync", StringComparison.Ordinal);
        int cancel = bank.IndexOf("private async Task CancelLoginAsync", StringComparison.Ordinal);
        Assert.True(finish >= 0 && cancel > finish);
        string body = bank[finish..cancel];
        int expired = body.IndexOf("state == \"login_expired\"", StringComparison.Ordinal);
        int cleared = body.IndexOf("review = null;", expired, StringComparison.Ordinal);
        int load = body.IndexOf("_ = LoadAsync();", expired, StringComparison.Ordinal);
        Assert.True(expired >= 0 && cleared > expired && load > cleared);

        int lists = 0;
        var store = new MemoryStore();
        var client = await ClientAsync(store, request =>
        {
            Assert.EndsWith("/banks/live/list", request.RequestUri!.AbsolutePath);
            lists++;
            return Reply(LiveList(false, sber: "absent", generation: 2));
        });
        var coordinator = new BankCoordinator(client, store);
        await coordinator.LoadAsync("owner");
        var started = DateTime.UtcNow;
        var link = await coordinator.WaitUntilLoginSettledAsync(
            "owner", "sber_web", default, TimeSpan.FromMilliseconds(500));
        Assert.Equal("absent", link.State);
        Assert.Equal(2, lists);
        Assert.True(DateTime.UtcNow - started < TimeSpan.FromSeconds(2));
    }

    /// <summary>Находит корень репозитория относительно каталога тестов.</summary>
    private static string RepoRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory != null && !File.Exists(Path.Combine(directory.FullName, "AGENTS.md")))
            directory = directory.Parent;
        return directory?.FullName ?? throw new InvalidOperationException("Repository root was not found.");
    }
}
