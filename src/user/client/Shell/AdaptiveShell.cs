using FinanceAI.Core;
using FinanceAI.Core.Analytics;
using FinanceAI.Core.Chat;
using FinanceAI.Features.Account;
using FinanceAI.Features.Analytics;
using FinanceAI.Features.Chat;
using Microsoft.Extensions.DependencyInjection;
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

    private readonly AccountWorkspace workspace;
    private readonly Grid frame = new();
    private readonly Grid content = new();
    private readonly Label status = Text("Подключаем устройство…", 16, "Muted");
    private readonly Button retry = ActionButton("Повторить проверку");
    private readonly View[] destinations;
    private readonly Grid curtain = new() { IsVisible = false };
    private readonly OnboardingView onboarding;
    private readonly SignInView signIn;
    private readonly SettingsView settings;
    private readonly BankView bankView;
    private readonly LockView lockedView;
    private readonly ChatView chatView;
    private readonly AnalyticsView analyticsView;
    private readonly ChatCoordinator chat;
    private readonly AnalyticsCoordinator analytics;
    private NavigationLayout layout;
    private View? navigation;
    private int selected;
    private bool expanded;
    private bool locked;
    private bool providerMasked;
    private bool workspaceReady;
    private readonly ScrollView bankPage;
    private Task cleanup = Task.CompletedTask;
    private CancellationTokenSource activity = new();

    public AdaptiveShell(AccountWorkspace workspace)
    {
        this.workspace = workspace;
        var services = IPlatformApplication.Current?.Services
            ?? throw new InvalidOperationException("Chat services are not registered.");
        chat = services.GetRequiredService<ChatCoordinator>();
        analytics = services.GetRequiredService<AnalyticsCoordinator>();
        onboarding = new(workspace);
        signIn = new(workspace);
        settings = new(workspace);
        bankView = new(workspace);
        bankPage = new ScrollView { Content = bankView };
        lockedView = new(workspace);
        chatView = new(chat, workspace);
        analyticsView = new(analytics);
        workspace.Lock.RegisterClear(ClearWorkspace);
        workspace.Changed += ShowGate;
        SafeAreaEdges = SafeAreaEdges.All;
        Theme(this, BackgroundColorProperty, "Surface");
        Theme(curtain, BackgroundColorProperty, "Surface");
        curtain.Add(lockedView);
        retry.IsVisible = false;
        retry.Clicked += async (_, _) => await PrepareAsync();
        destinations =
        [
            chatView,
            analyticsView,
            settings
        ];
        foreach (var page in destinations)
            content.Add(page);
        content.Add(onboarding);
        content.Add(signIn);
        content.Add(bankPage);
        var prepare = new VerticalStackLayout
        {
            Padding = 16, Spacing = 12, VerticalOptions = LayoutOptions.End, Children = { status, retry }
        };
        content.Add(prepare);
        frame.Add(content);
        Content = new Grid { Children = { frame, curtain } };
        SizeChanged += (_, _) => ArrangeNavigation();
        Loaded += async (_, _) =>
        {
#if ANDROID
            if (Window != null)
            {
                Window.Stopped -= OnStopped;
                Window.Stopped += OnStopped;
            }
#endif
            await PrepareAsync();
        };
        Select(0);
        ShowGate();
    }

    private async Task PrepareAsync()
    {
        var token = activity.Token;
        retry.IsVisible = false;
        status.Text = "Подключаем устройство…";
        workspace.Gate = WorkspaceGate.Preparing;
        try
        {
            var state = await Task.Run(() => workspace.Enrollment.PrepareAsync(token), token);
            token.ThrowIfCancellationRequested();
            workspace.Attempt = await workspace.Onboarding.ResumeAsync(token);
            if (workspace.Attempt.Phase is not ("bound" or "new" or "missing") && state.Phase != "bound")
            {
                workspace.Gate = WorkspaceGate.Onboarding;
                workspace.Status = "Подключение не завершено. Перед продолжением нужно проверить статус.";
            }
            else if (state.Phase == "bound" || workspace.Attempt.Phase == "bound")
            {
                if (await workspace.SignIn.RestoreAsync(token))
                {
                    workspace.Profile = await workspace.Account.GetAsync(token);
                    await EnterAfterAuthenticationAsync(token);
                }
                else if (workspace.SignIn.CertificateRejected)
                {
                    workspace.Purpose = "recover";
                    await workspace.Onboarding.PrepareAsync(token, true);
                    workspace.Attempt = await workspace.Onboarding.ResumeAsync(token);
                    workspace.Gate = WorkspaceGate.Recovery;
                }
                else
                    workspace.Gate = WorkspaceGate.SignIn;
                status.Text = "Устройство подключено. Для продолжения нужен вход.";
            }
            else
            {
                workspace.Gate = WorkspaceGate.Onboarding;
                workspace.Purpose ??= "register";
                status.Text = "Устройство готово к подключению.";
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception)
        {
            if (token.IsCancellationRequested)
                return;
            status.Text = "Не удалось подготовить устройство. Разблокируй его и повтори проверку.";
            retry.IsVisible = true;
            workspace.Gate = WorkspaceGate.Onboarding;
        }
        workspace.Notify();
        ShowGate();
    }

    /// <summary>Блокирует сеанс при остановке окна даже с открытым системным диалогом.</summary>
    private void OnStopped(object? sender, EventArgs args) => LockWorkspace();

    /// <summary>Скрывает содержимое на время системного диалога, сохраняя запрос до остановки окна.</summary>
    internal void Mask()
    {
#if ANDROID
        if (!locked && workspace.Passkeys is PasskeyBridge { IsActive: true })
        {
            providerMasked = true;
            curtain.IsVisible = false;
            frame.IsVisible = false;
            bankView.ClearSensitive();
            settings.CloseBanks();
            return;
        }
#endif
        LockWorkspace();
    }

    /// <summary>Отменяет активные запросы и очищает экран при блокировке.</summary>
    private void LockWorkspace()
    {
        if (locked) return;
        providerMasked = false;
        locked = true;
        curtain.IsVisible = true;
        frame.IsVisible = false;
        activity.Cancel();
        workspace.ClearSecrets();
        ClearWorkspace();
        cleanup = workspace.Lock.LockAsync(workspace.Session);
        workspace.Gate = WorkspaceGate.Locked;
        workspaceReady = false;
    }

    private void ClearWorkspace()
    {
        bankView.ClearSensitive();
        settings.CloseBanks();
        _ = workspace.Banks.ClearSensitiveStateAsync();
        chat.Reset();
        analytics.Reset();
        chatView.ClearSensitive();
        analyticsView.ClearSensitive();
        workspaceReady = false;
    }

    internal async void Resume()
    {
        if (providerMasked)
        {
            providerMasked = false;
            ShowGate();
            return;
        }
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
        workspace.Gate = WorkspaceGate.Locked;
        ShowGate();
    }

    private void ShowGate()
    {
        if (providerMasked || locked) return;
        bool ready = workspace.Gate == WorkspaceGate.Ready;
        destinations[0].IsVisible = ready && selected == 0;
        destinations[1].IsVisible = ready && selected == 1;
        destinations[2].IsVisible = ready && selected == 2;
        onboarding.IsVisible = workspace.Gate is WorkspaceGate.Onboarding or WorkspaceGate.Recovery or WorkspaceGate.Preparing;
        signIn.IsVisible = workspace.Gate == WorkspaceGate.SignIn;
        bankPage.IsVisible = workspace.Gate == WorkspaceGate.BankPrompt;
        status.IsVisible = workspace.Gate is WorkspaceGate.Preparing or WorkspaceGate.Onboarding;
        retry.IsVisible = retry.IsVisible && workspace.Gate is WorkspaceGate.Onboarding or WorkspaceGate.Preparing;
        if (workspace.Gate == WorkspaceGate.Locked)
        {
            curtain.IsVisible = true;
            frame.IsVisible = false;
            workspaceReady = false;
        }
        else
        {
            curtain.IsVisible = false;
            frame.IsVisible = true;
        }
        if (workspace.Gate is WorkspaceGate.Onboarding or WorkspaceGate.Recovery)
            onboarding.Render();
        if (workspace.Gate == WorkspaceGate.SignIn)
            signIn.Render();
        if (workspace.Gate == WorkspaceGate.BankPrompt)
        {
            if (selected != 0)
            {
                selected = 0;
                ArrangeNavigation(true);
            }
            workspaceReady = false;
            bankView.Open();
            if (workspace.Gate != WorkspaceGate.BankPrompt) return;
        }
        else
        {
            bankView.ClearSensitive();
            if (!ready) settings.CloseBanks();
        }
        if (workspace.Gate == WorkspaceGate.Ready)
        {
            if (selected == 2) settings.Render();
            else settings.CloseBanks();
            if (workspace.Profile == null)
                _ = LoadProfileAsync();
            if (!workspaceReady)
            {
                workspaceReady = true;
                _ = OpenWorkspaceAsync();
            }
            else
            {
                chatView.Render();
                analyticsView.Render();
            }
        }
        else if (workspace.Gate is WorkspaceGate.SignIn or WorkspaceGate.Onboarding or WorkspaceGate.Recovery)
        {
            bankView.ClearSensitive();
            settings.CloseBanks();
            _ = workspace.Banks.ClearSensitiveStateAsync(logout: workspace.Gate == WorkspaceGate.SignIn);
            if (workspaceReady)
            {
                workspaceReady = false;
                _ = chat.SignOutAsync();
                analytics.Reset();
                chatView.ClearSensitive();
                analyticsView.ClearSensitive();
            }
        }
        if (navigation != null)
            navigation.IsVisible = ready;
    }

    private async Task LoadProfileAsync()
    {
        try { workspace.Profile = await workspace.Account.GetAsync(activity.Token); }
        catch (Exception) { }
        settings.Render();
        if (workspace.Gate == WorkspaceGate.Ready)
            await OpenWorkspaceAsync();
    }

    private async Task OpenWorkspaceAsync()
    {
        if (workspace.Profile == null)
            return;
        await chatView.ActivateAsync();
        await analyticsView.ActivateAsync();
    }

    /// <summary>Ведёт возврат по карте первого входа и настроек, не запирая пользователя до чата.</summary>
    protected override bool OnBackButtonPressed()
    {
        if (workspace.Gate == WorkspaceGate.BankPrompt)
            return bankView.HandleBack();
        if (workspace.Gate == WorkspaceGate.Ready && selected == 2 && settings.HandleBankBack())
            return true;
        if (workspace.Gate == WorkspaceGate.Ready && selected == 2 && workspace.SettingsSection != "profile" &&
            !workspace.Wide)
        {
            workspace.SettingsSection = "profile";
            settings.Render();
            return true;
        }
        if (workspace.Gate == WorkspaceGate.Ready && selected == 2)
        {
            Select(0);
            return true;
        }
        return base.OnBackButtonPressed();
    }

    private Task EnterAfterAuthenticationAsync(CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        workspace.Gate = WorkspaceGate.BankPrompt;
        workspace.Notify();
        return Task.CompletedTask;
    }

    private void Select(int index)
    {
        selected = index;
        ShowGate();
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
        navigation.IsVisible = workspace.Gate == WorkspaceGate.Ready;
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
