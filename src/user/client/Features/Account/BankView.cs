using FinanceAI.Core.Account;

namespace FinanceAI.Features.Account;

/// <summary>Показывает выбор и список банков без запроса банковских секретов.</summary>
internal sealed class BankView : ScrollView
{
    private readonly AccountWorkspace workspace;
    private readonly VerticalStackLayout stack = AccountChrome.Column();
    private bool settingsMode;

    public BankView(AccountWorkspace workspace)
    {
        this.workspace = workspace;
        Content = stack;
        workspace.Lock.RegisterClear(ClearSensitive);
    }

    public void Render(bool settingsMode = false)
    {
        this.settingsMode = settingsMode;
        stack.Clear();
        stack.Add(AccountChrome.Title(settingsMode ? "Банки" : "Выбери первый банк"));
        stack.Add(AccountChrome.Text(
            "Мы сохраняем только выбранный банк. Пароли, SMS-коды, cookies и данные сессии не передаются и не сохраняются.",
            16, "Muted"));
        var current = workspace.Banks.Current;
        if (current == null)
        {
            stack.Add(AccountChrome.Text(settingsMode ? "Загружаем банки…" : "Проверяем подключения…", 16, "Muted"));
            return;
        }

        if (!settingsMode && current.Banks.All(x => !x.Connected))
        {
            foreach (var bank in current.Banks)
                AddBankChoice(bank);
            AddSkip();
        }
        else
        {
            foreach (var bank in current.Banks.Where(x => x.Connected))
                AddConnected(bank);
            if (settingsMode)
                AddBankChoice(new BankConnection(new BankDefinition("", "Добавить банк"), false));
        }
    }

    private void AddBankChoice(BankConnection connection)
    {
        var button = AccountChrome.Action(connection.Bank.Name, !settingsMode);
        button.MinimumWidthRequest = 48;
        button.MinimumHeightRequest = 48;
        SemanticProperties.SetDescription(button, connection.Bank.Name);
        if (connection.Bank.ProviderId.Length != 0)
            button.Clicked += async (_, _) => await AddAsync(connection.Bank.ProviderId);
        stack.Add(button);
    }

    private void AddConnected(BankConnection connection)
    {
        var row = new HorizontalStackLayout { Spacing = 8 };
        row.Add(AccountChrome.Text(connection.Bank.Name, 16, "Ink"));
        var remove = AccountChrome.Action("Удалить");
        remove.MinimumWidthRequest = 48;
        remove.MinimumHeightRequest = 48;
        SemanticProperties.SetDescription(remove, "Удалить подключение к банку " + connection.Bank.Name);
        remove.Clicked += async (_, _) => await RemoveAsync(connection.Bank.ProviderId);
        row.Add(remove);
        stack.Add(AccountChrome.Panel(row));
    }

    private void AddSkip()
    {
        var skip = AccountChrome.Action("Пропустить");
        skip.MinimumWidthRequest = 48;
        skip.MinimumHeightRequest = 48;
        skip.Clicked += async (_, _) =>
        {
            if (workspace.Profile?.Subject is { } subject)
                await workspace.Banks.DismissAsync(subject);
            workspace.Gate = WorkspaceGate.Ready;
            workspace.Notify();
        };
        stack.Add(skip);
    }

    private async Task AddAsync(string providerId)
    {
        if (workspace.Profile?.Subject is not { } subject)
            return;
        try
        {
            await workspace.Banks.AddAsync(subject, providerId);
            await workspace.Banks.LoadAsync(subject);
            Render(settingsMode);
        }
        catch (Exception ex) { workspace.Fail(ex); Render(settingsMode); }
    }

    private async Task RemoveAsync(string providerId)
    {
        if (workspace.Profile?.Subject is not { } subject)
            return;
        try
        {
            await workspace.Banks.RemoveAsync(subject, providerId);
            await workspace.Banks.LoadAsync(subject);
            Render(settingsMode);
        }
        catch (Exception ex) { workspace.Fail(ex); Render(settingsMode); }
    }

    private void ClearSensitive()
    {
        stack.Clear();
        workspace.Banks.ExitEntry();
    }
}
