using FinanceAI.Core.Transport;

namespace FinanceAI;

public partial class App : Application
{
    private readonly EnrollmentClient enrollment;
    private readonly SessionCoordinator session;

    public App(EnrollmentClient enrollment, SessionCoordinator session)
    {
        InitializeComponent();
        this.enrollment = enrollment;
        this.session = session;
        UserAppTheme = (AppTheme)Preferences.Default.Get("theme", (int)AppTheme.Unspecified);
    }

    protected override Window CreateWindow(IActivationState? activationState)
    {
        var shell = new AdaptiveShell(enrollment, session);
        var window = new Window(shell) { Title = "Finance AI" };
        window.Deactivated += (_, _) => shell.Mask();
        window.Activated += (_, _) => shell.Resume();
        window.Stopped += (_, _) => shell.Mask();
        window.Resumed += (_, _) => shell.Resume();
        return window;
    }
}
