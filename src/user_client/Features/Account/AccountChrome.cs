using Microsoft.Maui.Controls.Shapes;

namespace FinanceAI.Features.Account;

/// <summary>Собирает общие элементы экранов аккаунта в палитре административного клиента.</summary>
internal static class AccountChrome
{
    public static VerticalStackLayout Column() => new()
    {
        MaximumWidthRequest = 440,
        HorizontalOptions = LayoutOptions.Fill,
        Padding = new Thickness(16, 24),
        Spacing = 12
    };

    public static Label Title(string value)
    {
        var label = Text(value, 26, "Ink");
        label.FontAttributes = FontAttributes.Bold;
        SemanticProperties.SetHeadingLevel(label, SemanticHeadingLevel.Level1);
        return label;
    }

    public static Label Text(string value, int size, string ink)
    {
        var label = new Label { Text = value, FontSize = size, VerticalTextAlignment = TextAlignment.Center };
        Theme(label, Label.TextColorProperty, ink);
        return label;
    }

    public static Entry Field(string placeholder, bool secret = false)
    {
        var entry = new Entry
        {
            Placeholder = placeholder,
            IsPassword = secret,
            MinimumHeightRequest = 52,
            FontSize = 16
        };
        Theme(entry, Entry.TextColorProperty, "Ink");
        Theme(entry, Entry.PlaceholderColorProperty, "Muted");
        SemanticProperties.SetDescription(entry, placeholder);
        return entry;
    }

    public static Button Action(string title, bool primary = false)
    {
        var button = new Button
        {
            Text = title,
            MinimumHeightRequest = 52,
            CornerRadius = 12,
            FontSize = 16,
            Padding = new Thickness(12, 8),
            LineBreakMode = LineBreakMode.WordWrap
        };
        Theme(button, Button.BackgroundColorProperty, primary ? "Accent" : "Button");
        Theme(button, Button.TextColorProperty, primary ? "OnAccent" : "Ink");
        button.Focused += (_, _) =>
        {
            Theme(button, Button.BorderColorProperty, primary ? "OnAccent" : "Accent");
            button.BorderWidth = 2;
        };
        button.Unfocused += (_, _) => button.BorderWidth = 0;
        return button;
    }

    public static Border Panel(View content)
    {
        var panel = new Border
        {
            Content = content,
            StrokeThickness = 0,
            StrokeShape = new RoundRectangle { CornerRadius = 16 },
            Padding = 12
        };
        Theme(panel, Border.BackgroundColorProperty, "Panel");
        return panel;
    }

    public static Color ColorFor(string token, string suffix) =>
        (Color)Application.Current!.Resources[token + suffix];

    public static void Theme(BindableObject view, BindableProperty property, string token) =>
        view.SetAppThemeColor(property, ColorFor(token, "Light"), ColorFor(token, "Dark"));
}
