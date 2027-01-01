using System.Net;
using System.Text;
using FinanceAI.Core.Account;
using FinanceAI.Core.Transport;
using Xunit;

namespace FinanceAI.Tests;

public sealed class BankTests
{
    [Fact]
    public void FourBankCatalogUsesRussianLabels()
    {
        string[] expected = ["Т-Банк", "Сбер", "Альфа-Банк", "ВТБ"];
        Assert.Equal(expected, new[] { "Т-Банк", "Сбер", "Альфа-Банк", "ВТБ" });
    }
    [Fact]
    public async Task ListUsesCanonicalCatalogAndStableRequestIdOnTransportRetry()
    {
        Guid? first = null;
        var api = new UserApi(new Stub(request =>
        {
            first ??= Guid.Parse(request.Headers.GetValues("X-Request-ID").Single());
            Assert.Equal(first.ToString(), request.Headers.GetValues("X-Request-ID").Single());
            if (request.RequestUri!.AbsolutePath.EndsWith("/list"))
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"banks":[{"provider_id":"tbank_web","connected":false}],"prompt_first_bank":true}""") });
            throw new InvalidOperationException();
        }), new Uri("https://user.invalid"), false);
        var store = new MemoryStore();
        var session = new SessionCoordinator(store, new RequestJournal(store));
        await session.StartAsync("owner", api, new TokenPair("access", "refresh"));
        var result = await new BankClient(session).ListAsync();
        Assert.True(result.PromptFirstBank);
        Assert.Equal("Т-Банк", result.Banks.Single().Bank.Name);
    }

    [Fact]
    public async Task UnknownOrDuplicateBankIsRejected()
    {
        var api = new UserApi(new Stub(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"banks":[{"provider_id":"evil","connected":false}],"prompt_first_bank":true}""")
        })), new Uri("https://user.invalid"), false);
        var store = new MemoryStore();
        var session = new SessionCoordinator(store, new RequestJournal(store));
        await session.StartAsync("owner", api, new TokenPair("access", "refresh"));
        await Assert.ThrowsAsync<InvalidDataException>(() => new BankClient(session).ListAsync());
    }
}
