using System.Net;
using FinanceAI.Core.Account;
using FinanceAI.Core.Transport;
using Xunit;

namespace FinanceAI.Tests;

/// <summary>Проверяет контракт банков, повтор запросов и границы сеанса.</summary>
public sealed class BankTests
{
    private const string Empty = """{"banks":[],"prompt_first_bank":true}""";
    private const string Sber = """{"provider_id":"sber_web","label":"Сбер","status":"saved"}""";

    /// <summary>Создаёт синтетическую авторизованную сессию.</summary>
    private static async Task<BankClient> ClientAsync(MemoryStore store, Func<HttpRequestMessage, Task<HttpResponseMessage>> send,
        string subject = "owner")
    {
        var api = new UserApi(new Stub(send), new Uri("https://user.invalid"), false);
        var session = new SessionCoordinator(store, new RequestJournal(store));
        await session.StartAsync(subject, api, new TokenPair("access", "refresh"));
        return new BankClient(session);
    }

    /// <summary>Формирует ответ сервера с заданным JSON.</summary>
    private static Task<HttpResponseMessage> Reply(string json) =>
        Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json) });

    /// <summary>Проверяет четыре доступных варианта и повтор после обрыва связи.</summary>
    [Fact]
    public async Task EmptyInventoryUsesCanonicalCatalogAndStableRequestIdOnTransportRetry()
    {
        var ids = new List<Guid>();
        var client = await ClientAsync(new(), request =>
        {
            Assert.EndsWith("/banks/list", request.RequestUri!.AbsolutePath);
            ids.Add(Guid.Parse(request.Headers.GetValues("X-Request-ID").Single()));
            if (ids.Count == 1) throw new HttpRequestException();
            return Reply(Empty);
        });
        var result = await client.ListAsync();
        Assert.Equal(2, ids.Count);
        Assert.Equal(ids[0], ids[1]);
        Assert.True(result.PromptFirstBank);
        Assert.All(result.Banks, bank => Assert.False(bank.Connected));
        Assert.Equal(["Т-Банк", "Сбер", "Альфа-Банк", "ВТБ"], result.Banks.Select(x => x.Bank.Name));
        Assert.Equal(["tbank_web", "sber_web", "alfa_web", "vtb_web"], result.Banks.Select(x => x.Bank.ProviderId));
    }

    /// <summary>Проверяет порядок каталога при ответе с сохранёнными банками.</summary>
    [Fact]
    public async Task SavedBanksAreOrderedAndExcludedFromAvailableChoices()
    {
        var client = await ClientAsync(new(), _ => Reply($$"""
            {"banks":[{"provider_id":"vtb_web","label":"ВТБ","status":"saved"},{{Sber}}],"prompt_first_bank":false}
            """));
        var result = await client.ListAsync();
        Assert.False(result.PromptFirstBank);
        Assert.Equal(["Сбер", "ВТБ"], result.Banks.Where(x => x.Connected).Select(x => x.Bank.Name));
        Assert.Equal(["Т-Банк", "Альфа-Банк"], result.Banks.Where(x => !x.Connected).Select(x => x.Bank.Name));
    }

    /// <summary>Отклоняет неизвестные, повторные или противоречивые записи.</summary>
    [Theory]
    [InlineData(Sber + "," + Sber, "false")]
    [InlineData(Sber, "true")]
    [InlineData("""{"provider_id":"evil","label":"Сбер","status":"saved"}""", "false")]
    [InlineData("""{"provider_id":"sber_web","label":"sber_web","status":"saved"}""", "false")]
    [InlineData("""{"provider_id":"sber_web","label":"Сбер","status":"unknown"}""", "false")]
    public async Task InvalidInventoryIsRejected(string items, string prompt)
    {
        var client = await ClientAsync(new(), _ => Reply($$"""{"banks":[{{items}}],"prompt_first_bank":{{prompt}}}"""));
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
            if (calls.Count == 1) return await Reply(Empty);
            Assert.Equal("""{"provider_id":"sber_web"}""", await request.Content!.ReadAsStringAsync());
            return await Reply($$"""{"provider_id":"{{returnedId}}","present":true}""");
        });
        var coordinator = new BankCoordinator(client, store);
        await coordinator.LoadAsync("owner");
        var save = coordinator.SaveFirstAsync("owner", "sber_web", default);
        if (accepted) await save;
        else await Assert.ThrowsAsync<InvalidDataException>(() => save);
        Assert.Equal(["/user/v1/banks/list", "/user/v1/banks/add"], calls);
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
        pending.SetResult(await Reply(Empty));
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
            if (request.RequestUri!.AbsolutePath.EndsWith("/list")) return Reply(Empty);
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
}
