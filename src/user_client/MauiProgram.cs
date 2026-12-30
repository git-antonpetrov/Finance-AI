using FinanceAI.Core.Transport;

namespace FinanceAI;

public static class MauiProgram
{
    public static MauiApp CreateMauiApp()
    {
        var builder = MauiApp.CreateBuilder().UseMauiApp<App>();
        builder.Services.AddSingleton<IProtectedStore, ProtectedStore>();
        builder.Services.AddSingleton<IKeyStore, DeviceIdentity>();
        builder.Services.AddSingleton(new Endpoints(new("https://enroll.example.org"), new("https://user.example.org")));
        builder.Services.AddSingleton<EnrollmentClient>();
        builder.Services.AddSingleton<RequestJournal>();
        builder.Services.AddSingleton<SessionCoordinator>();
        return builder.Build();
    }
}
