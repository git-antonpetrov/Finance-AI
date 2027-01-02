using Microsoft.Maui.Controls;
using FinanceAI.Core.Account;
namespace FinanceAI.Features.Account;
internal sealed class ProviderLoginView : ContentView
{
    internal const string Disclosure = BankClient.Disclosure;
    private readonly Entry token = new() { IsPassword = true, Placeholder = "Вставь токен", MinimumHeightRequest = 52 };
    public ProviderLoginView() { var text = new Label { Text = Disclosure, LineBreakMode = LineBreakMode.WordWrap }; SemanticProperties.SetDescription(token, "Токен API Т-Инвестиции"); Content = new VerticalStackLayout { Spacing = 12, Children = { text, token } }; }
    internal string Value => token.Text ?? string.Empty;
    internal void Clear() => token.Text = string.Empty;
}

