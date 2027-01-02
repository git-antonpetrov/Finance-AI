using FinanceAI.Features.Account;

namespace FinanceAI;

public partial class App : Application
{
    private readonly AccountWorkspace workspace;

    public App(AccountWorkspace workspace)
    {
        InitializeComponent();
        this.workspace = workspace;
        UserAppTheme = (AppTheme)Preferences.Default.Get("theme", (int)AppTheme.Unspecified);
    }

    protected override Window CreateWindow(IActivationState? activationState)
    {
        var shell = new AdaptiveShell(workspace);
        var window = new Window(shell) { Title = "Finance AI" };
        window.Deactivated += (_, _) => shell.Mask();
        window.Activated += (_, _) => shell.Resume();
        window.Stopped += (_, _) => shell.Mask();
        window.Resumed += (_, _) => shell.Resume();
        return window;
    }
}
