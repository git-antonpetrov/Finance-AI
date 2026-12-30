using FinanceAI.Core;
using FinanceAI.Core.Transport;
using Microsoft.Maui.Controls.Shapes;
using Path = Microsoft.Maui.Controls.Shapes.Path;

namespace FinanceAI;

internal sealed class AdaptiveShell : ContentPage
{
    private static readonly string[] Titles = ["Чат", "Аналитика", "Настройки"];
    private static readonly string[] Icons =
    [
        "M3,4 H21 V17 H11 L5,21 V17 H3 Z M7,9 H17 M7,13 H13",
        "M3,20 H21 M6,17 V11 M12,17 V4 M18,17 V8",
        "M3,6 H9 M13,6 H21 M3,18 H13 M17,18 H21 M9,3 H13 V9 H9 Z M13,15 H17 V21 H13 Z"
    ];

    private readonly EnrollmentClient enrollment;
    private readonly SessionCoordinator session;
    private readonly Grid frame = new();
    private readonly Grid content = new();
    private readonly Label status = Text("Подключаем устройство…", 16, "Muted");
    private readonly Button retry = ActionButton("Повторить проверку");
    private readonly ScrollView[] destinations;
    private readonly Grid curtain = new() { IsVisible = false };
    private readonly VerticalStackLayout detail = new() { Spacing = 16 };
    private NavigationLayout layout;
    private View? navigation;
    private Button? opener;
    private int selected;
    private bool expanded;
    private bool locked;
    private Task cleanup = Task.CompletedTask;
    private CancellationTokenSource activity = new();

    public AdaptiveShell(EnrollmentClient enrollment, SessionCoordinator session)
    {
        this.enrollment = enrollment;
        this.session = session;
        SafeAreaEdges = SafeAreaEdges.All;
        Theme(this, BackgroundColorProperty, "Surface");
        Theme(curtain, BackgroundColorProperty, "Surface");
        curtain.Add(Text("Finance AI", 26, "Ink"));
        detail.Padding = 24;
        detail.MaximumWidthRequest = 440;
        retry.IsVisible = false;
        retry.Clicked += async (_, _) => await PrepareAsync();
        destinations =
        [
            Pane("Чат", "Начни диалог с помощником", "Войди, чтобы открыть переписку и проверить статус операций."),
            Pane("Аналитика", "Отчёты по счетам", "Войди, чтобы увидеть доступные отчёты и выбрать период."),
            Settings()
        ];
        foreach (var page in destinations)
            content.Add(page);
        frame.Add(content);
        Content = new Grid { Children = { frame, curtain } };
        SizeChanged += (_, _) => ArrangeNavigation();
        Loaded += async (_, _) => await PrepareAsync();
        Select(0);
    }

    private async Task PrepareAsync()
    {
        var token = activity.Token;
        retry.IsVisible = false;
        status.Text = "Подключаем устройство…";
        try
        {
            var state = await Task.Run(() => enrollment.PrepareAsync(token), token);
            token.ThrowIfCancellationRequested();
            status.Text = state.Phase switch
            {
                "bound" => "Устройство подключено. Для продолжения нужен вход.",
                "new" => "Устройство готово к подключению.",
                _ => "Подключение не завершено. Перед продолжением нужно проверить статус."
            };
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception)
        {
            if (token.IsCancellationRequested)
                return;
            status.Text = "Не удалось подготовить устройство. Разблокируй его и повтори проверку.";
            retry.IsVisible = true;
        }
    }

    internal void Mask()
    {
        if (locked)
            return;
        locked = true;
        curtain.IsVisible = true;
        frame.IsVisible = false;
        activity.Cancel();
        CloseDetail();
        cleanup = session.LockAsync();
    }

    internal async void Resume()
    {
        if (!locked)
            return;
        try { await cleanup; }
        catch (Exception)
        {
            status.Text = "Не удалось завершить сеанс. Перезапусти приложение.";
            curtain.Clear();
            curtain.Add(Text(status.Text, 16, "Ink"));
            return;
        }
        if (!locked)
            return;
        locked = false;
        activity.Dispose();
        activity = new();
        frame.IsVisible = true;
        curtain.IsVisible = false;
        await PrepareAsync();
    }

    private ScrollView Pane(string title, string heading, string message)
    {
        var stack = Column(title);
        stack.Add(Text(heading, 19, "Ink"));
        stack.Add(Text(message, 16, "Muted"));
        if (title == Titles[0])
        {
            stack.Add(status);
            stack.Add(retry);
        }
        foreach (string label in new[] { "Создать аккаунт", "Войти", "Восстановить доступ" })
        {
            var button = ActionButton(label, label == "Создать аккаунт");
            button.Clicked += (_, _) => ShowDetail(button);
            stack.Add(button);
        }
        return new ScrollView { Content = stack };
    }

    private void ShowDetail(Button button)
    {
        opener = button;
        var back = ActionButton("Назад");
        back.Clicked += (_, _) => CloseDetail();
        detail.Clear();
        detail.Add(back);
        detail.Add(Text(button.Text, 26, "Ink"));
        detail.Add(Text(button.Text switch
        {
            "Восстановить доступ" => "Понадобится подтверждённая почта или телефон. Если включена двухфакторная защита, подготовь второй фактор или резервный код.",
            "Создать аккаунт" => "Для регистрации понадобятся почта или телефон, новый пароль и согласие на обработку данных.",
            _ => "Для входа понадобятся логин и пароль. Если включена двухфакторная защита, подготовь второй фактор."
        }, 16, "Muted"));
        detail.Add(Text("В этой сборке подключение к сервису пока недоступно.", 16, "Ink"));
        destinations[selected].IsVisible = false;
        content.Add(new ScrollView { Content = detail });
        back.Dispatcher.Dispatch(() => back.Focus());
    }

    private void CloseDetail()
    {
        if (opener == null)
            return;
        var scroll = (ScrollView)content.Children[^1];
        scroll.Content = null;
        content.Remove(scroll);
        destinations[selected].IsVisible = true;
        opener.Focus();
        opener = null;
    }

    protected override bool OnBackButtonPressed()
    {
        if (opener == null)
            return base.OnBackButtonPressed();
        CloseDetail();
        return true;
    }

    private static VerticalStackLayout Column(string title)
    {
        var heading = Text(title, 26, "Ink");
        heading.FontAttributes = FontAttributes.Bold;
        SemanticProperties.SetHeadingLevel(heading, SemanticHeadingLevel.Level1);
        return new VerticalStackLayout
        {
            MaximumWidthRequest = 440, HorizontalOptions = LayoutOptions.Fill,
            Padding = new Thickness(16, 32), Spacing = 16, Children = { heading }
        };
    }

    private static ScrollView Settings()
    {
        var stack = Column(Titles[2]);
        stack.Add(Text("Оформление", 19, "Ink"));
        var group = new VerticalStackLayout { Spacing = 4, Padding = 12 };
        foreach (var (title, theme) in new[] { ("Как в системе", AppTheme.Unspecified),
            ("Светлое", AppTheme.Light), ("Тёмное", AppTheme.Dark) })
        {
            var option = new RadioButton
            {
                Content = title, GroupName = "Theme", MinimumHeightRequest = 52,
                IsChecked = Application.Current!.UserAppTheme == theme, FontSize = 16
            };
            Theme(option, RadioButton.TextColorProperty, "Ink");
            option.CheckedChanged += (_, args) =>
            {
                if (!args.Value)
                    return;
                Preferences.Default.Set("theme", (int)theme);
                Application.Current!.UserAppTheme = theme;
            };
            group.Add(option);
        }
        var panel = new Border { Content = group, StrokeThickness = 0, StrokeShape = new RoundRectangle { CornerRadius = 16 } };
        Theme(panel, BackgroundColorProperty, "Panel");
        stack.Add(panel);
        return new ScrollView { Content = stack };
    }

    private void Select(int index)
    {
        CloseDetail();
        selected = index;
        for (int i = 0; i < destinations.Length; i++)
            destinations[i].IsVisible = i == index;
        ArrangeNavigation(true);
    }

    private void ArrangeNavigation(bool force = false)
    {
        if (Width <= 0)
            return;
        var next = NavigationLayout.For(Width, DeviceInfo.Idiom == DeviceIdiom.Phone,
            DeviceInfo.Idiom == DeviceIdiom.Desktop, expanded);
        if (!force && next == layout)
            return;
        layout = next;
        if (navigation != null)
            frame.Remove(navigation);
        frame.RowDefinitions = new RowDefinitionCollection(new(GridLength.Star), new(GridLength.Auto));
        frame.ColumnDefinitions = new ColumnDefinitionCollection(new(layout.Bottom ? 0 : layout.Width), new(GridLength.Star));
        Grid.SetColumn(content, 1);
        var menu = new Grid { Padding = 8, RowSpacing = 8, ColumnSpacing = 4 };
        if (layout.Bottom)
            menu.ColumnDefinitions = new ColumnDefinitionCollection(new(GridLength.Star), new(GridLength.Star), new(GridLength.Star));
        else
        {
            for (int i = 0; i < 4; i++)
                menu.RowDefinitions.Add(new(GridLength.Auto));
            if (Width < 900)
            {
                var toggle = ActionButton(expanded ? "Свернуть" : "☰");
                SemanticProperties.SetDescription(toggle, expanded ? "Свернуть меню" : "Развернуть меню");
                toggle.Clicked += (_, _) => { expanded = !expanded; ArrangeNavigation(true); };
                menu.Add(toggle);
            }
            else
                menu.Add(Text("Finance AI", 19, "Ink"));
        }
        for (int i = 0; i < Titles.Length; i++)
            menu.Add(Destination(i), layout.Bottom ? i : 0, layout.Bottom ? 0 : i + 1);
        var panel = new Border
        {
            StrokeThickness = 0, StrokeShape = new RoundRectangle { CornerRadius = layout.Bottom ? 24 : 0 },
            Content = layout.Bottom ? menu : new ScrollView { Content = menu },
            MinimumHeightRequest = 68, MaximumWidthRequest = layout.Width,
            Margin = layout.Bottom ? new Thickness(16, 8, 16, 12) : 0
        };
        Theme(panel, BackgroundColorProperty, "Panel");
        navigation = panel;
        frame.Add(panel, layout.Bottom ? 1 : 0, layout.Bottom ? 1 : 0);
    }

    private View Destination(int index)
    {
        bool active = index == selected;
        string ink = active ? "OnAccent" : "Ink";
        var icon = new Path
        {
            Data = (Geometry)new PathGeometryConverter().ConvertFromInvariantString(Icons[index])!,
            WidthRequest = 24, HeightRequest = 24, StrokeThickness = 2,
            HorizontalOptions = LayoutOptions.Center, VerticalOptions = LayoutOptions.Center
        };
        icon.SetAppTheme(Shape.StrokeProperty, new SolidColorBrush(ColorFor(ink, "Light")),
            new SolidColorBrush(ColorFor(ink, "Dark")));
        var label = Text(Titles[index], 14, ink);
        label.HorizontalTextAlignment = TextAlignment.Center;
        label.LineBreakMode = LineBreakMode.CharacterWrap;
        label.IsVisible = !layout.Collapsed;
        label.FontAttributes = active ? FontAttributes.Bold : FontAttributes.None;
        var group = new StackLayout
        {
            Orientation = layout.Bottom ? StackOrientation.Vertical : StackOrientation.Horizontal,
            Padding = 4, Spacing = layout.Bottom ? 4 : 12, InputTransparent = true,
            HorizontalOptions = layout.Bottom || layout.Collapsed ? LayoutOptions.Center : LayoutOptions.Start,
            VerticalOptions = LayoutOptions.Center, Children = { icon, label }
        };
        var button = ActionButton("", active);
        button.MinimumWidthRequest = 48;
        button.Padding = 0;
        SemanticProperties.SetDescription(button, Titles[index] + (active ? ", выбрано" : ""));
        button.Clicked += (_, _) => Select(index);
        return new Grid { Children = { button, group } };
    }

    private static Button ActionButton(string title, bool primary = false)
    {
        var button = new Button
        {
            Text = title, MinimumHeightRequest = 52, CornerRadius = 12, FontSize = 16,
            Padding = new Thickness(12, 8), LineBreakMode = LineBreakMode.WordWrap
        };
        Theme(button, BackgroundColorProperty, primary ? "Accent" : "Button");
        Theme(button, Button.TextColorProperty, primary ? "OnAccent" : "Ink");
        button.Focused += (_, _) =>
        {
            Theme(button, Button.BorderColorProperty, primary ? "OnAccent" : "Accent");
            button.BorderWidth = 2;
        };
        button.Unfocused += (_, _) => button.BorderWidth = 0;
        return button;
    }

    private static Label Text(string value, int size, string ink)
    {
        var label = new Label { Text = value, FontSize = size, VerticalTextAlignment = TextAlignment.Center };
        Theme(label, Label.TextColorProperty, ink);
        return label;
    }

    private static Color ColorFor(string token, string suffix) => (Color)Application.Current!.Resources[token + suffix];

    private static void Theme(BindableObject view, BindableProperty property, string token) =>
        view.SetAppThemeColor(property, ColorFor(token, "Light"), ColorFor(token, "Dark"));
}
