using Android.App;
using Android.Content.PM;
using Android.OS;
using Android.Views;

namespace FinanceAI;

/// <summary>Защищает экран от снимков и очищает чувствительное состояние при уходе в фон.</summary>
[Activity(Theme = "@style/Maui.SplashTheme", MainLauncher = true, LaunchMode = LaunchMode.SingleTop, ConfigurationChanges = ConfigChanges.ScreenSize | ConfigChanges.Orientation | ConfigChanges.UiMode | ConfigChanges.ScreenLayout | ConfigChanges.SmallestScreenSize | ConfigChanges.Density)]
public class MainActivity : MauiAppCompatActivity
{
    /// <summary>Запрещает снимки и запись экрана на всём жизненном цикле окна.</summary>
    protected override void OnCreate(Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
        Window?.SetFlags(WindowManagerFlags.Secure, WindowManagerFlags.Secure);
    }

    /// <summary>Прячет банковские поля и кадры при потере фокуса.</summary>
    protected override void OnPause()
    {
        base.OnPause();
        HideSensitive();
    }

    /// <summary>Повторно очищает состояние при полной остановке окна.</summary>
    protected override void OnStop()
    {
        base.OnStop();
        HideSensitive();
    }

    /// <summary>Передаёт маскировку текущей оболочке, если она уже создана.</summary>
    private static void HideSensitive()
    {
        if (Microsoft.Maui.Controls.Application.Current?.Windows.FirstOrDefault()?.Page is AdaptiveShell shell)
            shell.Mask();
    }
}
