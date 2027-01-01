using System.Text.Json;
using Android.OS;
using AndroidX.Core.Content;
using AndroidX.Credentials;
using AndroidX.Credentials.Exceptions;
using FinanceAI.Core.Account;
using FinanceAI.Core.Transport;
using OperationCanceledException = System.OperationCanceledException;

namespace FinanceAI;

/// <summary>Передаёт параметры WebAuthn системному провайдеру из текущего окна приложения.</summary>
internal sealed class PasskeyBridge : IPasskeyBridge
{
    private Callback? active;
    internal bool IsActive => Volatile.Read(ref active) != null;

    /// <summary>Проверяет доступность системного API без запуска диалога.</summary>
    public Task<bool> IsAvailableAsync(CancellationToken cancellation) =>
        MainThread.InvokeOnMainThreadAsync(() =>
        {
            cancellation.ThrowIfCancellationRequested();
            try
            {
                var activity = CurrentActivity();
                return activity.GetSystemService(Android.Content.Context.KeyguardService) is
                    Android.App.KeyguardManager { IsDeviceSecure: true } && CredentialManager.Create(activity) != null;
            }
            catch (Exception) { return false; }
        });

    /// <summary>Запрашивает создание ключа доступа.</summary>
    public Task<JsonElement> CreateAsync(JsonElement options, CancellationToken cancellation) =>
        RunAsync(options, true, cancellation);

    /// <summary>Запрашивает подтверждение входа ключом доступа.</summary>
    public Task<JsonElement> GetAsync(JsonElement options, CancellationToken cancellation) =>
        RunAsync(options, false, cancellation);

    /// <summary>Проверяет версию Android и состояние окна перед обращением к провайдеру.</summary>
    private static MainActivity CurrentActivity() =>
        Build.VERSION.SdkInt >= BuildVersionCodes.P &&
        Platform.CurrentActivity is MainActivity { IsFinishing: false, IsDestroyed: false } activity
            ? activity : throw new PasskeyUnavailableException("Passkey provider is unavailable.");

    /// <summary>Удерживает обработчик до завершения запроса и связывает отмену с Android.</summary>
    private async Task<JsonElement> RunAsync(JsonElement options, bool registration, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        var callback = new Callback(registration);
        if (Interlocked.CompareExchange(ref active, callback, null) != null)
            throw new InvalidOperationException("Passkey ceremony already active.");
        WeakReference<MainActivity>? window = null;
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        void ActivityChanged(object? sender, ActivityStateChangedEventArgs args)
        {
            if (args.State == ActivityState.Destroyed && window != null &&
                window.TryGetTarget(out var activity) && args.Activity == activity)
                lifetime.Cancel();
        }

        try
        {
            string json = RequestJson(options, registration);
            using var signal = new CancellationSignal();
            if (options.TryGetProperty("timeout", out var timeout) && timeout.TryGetInt32(out int milliseconds) &&
                milliseconds > 0) lifetime.CancelAfter(milliseconds);
            using var link = lifetime.Token.Register(() =>
            {
                callback.Completion.TrySetCanceled(cancellation);
                try { signal.Cancel(); }
                catch (Java.Lang.Exception) { /* Отмена уже завершила задачу. */ }
            });
            await MainThread.InvokeOnMainThreadAsync(() =>
            {
                lifetime.Token.ThrowIfCancellationRequested();
                var activity = CurrentActivity();
                window = new(activity);
                Platform.ActivityStateChanged += ActivityChanged;
                var manager = CredentialManager.Create(activity);
                var executor = ContextCompat.GetMainExecutor(activity)
                    ?? throw new PasskeyUnavailableException("Main executor is unavailable.");
                if (registration)
                    manager.CreateCredentialAsync(activity, new CreatePublicKeyCredentialRequest(json),
                        signal, executor, callback);
                else
                {
                    var request = new GetCredentialRequest.Builder()
                        .AddCredentialOption(new GetPublicKeyCredentialOption(json)).Build();
                    manager.GetCredentialAsync(activity, request, signal, executor, callback);
                }
            });
            var result = await callback.Completion.Task;
            await MainThread.InvokeOnMainThreadAsync(() =>
            {
                lifetime.Token.ThrowIfCancellationRequested();
                if (window == null || !window.TryGetTarget(out var activity) || CurrentActivity() != activity)
                    throw new OperationCanceledException();
            });
            return result;
        }
        catch (OperationCanceledException) { throw new OperationCanceledException(cancellation); }
        catch (PasskeyUnavailableException) { throw; }
        catch (Exception error) { throw SafeError(error); }
        finally
        {
            Platform.ActivityStateChanged -= ActivityChanged;
            Interlocked.Exchange(ref active, null);
        }
    }

    /// <summary>Проверяет домен и обязательные параметры без повторной сериализации.</summary>
    private static string RequestJson(JsonElement options, bool registration)
    {
        if (options.ValueKind != JsonValueKind.Object ||
            string.IsNullOrWhiteSpace(options.GetProperty("challenge").GetString()))
            throw new InvalidDataException();
        var rp = registration ? options.GetProperty("rp").GetProperty("id") : options.GetProperty("rpId");
        var policy = registration ? options.GetProperty("authenticatorSelection") : options;
        if (rp.GetString() != Endpoints.FromAssembly(typeof(MauiProgram).Assembly).Enrollment.IdnHost ||
            policy.GetProperty("userVerification").GetString() != "required" ||
            registration && (options.GetProperty("user").ValueKind != JsonValueKind.Object ||
                options.GetProperty("pubKeyCredParams").GetArrayLength() == 0))
            throw new InvalidDataException();
        return options.GetRawText();
    }

    /// <summary>Заменяет ошибки провайдера безопасными исключениями без исходного текста.</summary>
    private static Exception SafeError(object error)
    {
        bool Is<T>() => error is T || error is Java.Lang.Object native &&
            Java.Lang.Class.FromType(typeof(T)).IsInstance(native);

        if (Is<CreateCredentialCancellationException>() || Is<GetCredentialCancellationException>())
            return new OperationCanceledException();
        if (Is<NoCredentialException>() || Is<CreateCredentialUnsupportedException>() ||
            Is<GetCredentialUnsupportedException>() || Is<CreateCredentialProviderConfigurationException>() ||
            Is<GetCredentialProviderConfigurationException>())
            return new PasskeyUnavailableException("Passkey provider is unavailable.");
        return new InvalidOperationException("Passkey ceremony failed.");
    }

    /// <summary>Принимает только ожидаемый тип ответа и завершает задачу один раз.</summary>
    private sealed class Callback(bool registration) : Java.Lang.Object, ICredentialManagerCallback
    {
        public TaskCompletionSource<JsonElement> Completion { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Передаёт безопасную причину отказа.</summary>
        public void OnError(Java.Lang.Object error) =>
            Completion.TrySetException(SafeError(error));

        /// <summary>Проверяет ответ и отделяет его от временного документа.</summary>
        public void OnResult(Java.Lang.Object? result)
        {
            if (Completion.Task.IsCompleted) return;
            try
            {
                string json = result switch
                {
                    CreatePublicKeyCredentialResponse created when registration => created.RegistrationResponseJson,
                    GetCredentialResponse { Credential: PublicKeyCredential key } when !registration =>
                        key.AuthenticationResponseJson,
                    _ => throw new InvalidDataException()
                };
                using var document = JsonDocument.Parse(json, new JsonDocumentOptions { AllowDuplicateProperties = false });
                Completion.TrySetResult(PasskeyPayload.RequireCredential(document.RootElement, registration));
            }
            catch (Exception error) { Completion.TrySetException(SafeError(error)); }
        }
    }
}
