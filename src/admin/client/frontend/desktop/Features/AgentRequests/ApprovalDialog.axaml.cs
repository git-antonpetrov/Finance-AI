using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает разметку с моделью раздела и системными диалогами.</summary>
internal sealed partial class ApprovalDialog : UserControl
{
    public ApprovalDialog() => InitializeComponent();

    internal Action? Return { get; init; }

    /// <summary>Показывает ошибку в закреплённой полосе состояния диалога без сдвига содержимого.</summary>
    internal void ShowToast(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            HideToast();
            return;
        }
        Warning.Text = text;
        ApprovalNotice.Classes.Set("error", true);
        ApprovalNotice.Height = 96;
    }

    /// <summary>Очищает текст полосы состояния и сохраняет зарезервированную высоту.</summary>
    private void HideToast()
    {
        Warning.Text = "";
        ApprovalNotice.Classes.Set("error", false);
        ApprovalNotice.Height = 96;
    }

    /// <summary>Выбирает локальный файл только для текущей страницы.</summary>
    private async void Choose(object? sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: DecisionRow row } || TopLevel.GetTopLevel(this) is not { } owner) return;
        var files = await owner.StorageProvider.OpenFilePickerAsync(new() { Title = row.Title });
        if (TopLevel.GetTopLevel(this) == owner && files.FirstOrDefault()?.TryGetLocalPath() is string path) row.SetFile(path);
    }

    /// <summary>Сохраняет файлы и комментарий для повторной попытки при отказе.</summary>
    private async void Confirm(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not RequestsViewModel { Busy: false, CanConfirm: true } model) return;
        HideToast();
        await model.DecideAsync(true, model.Batch);
        if (model.Token.IsCancellationRequested) return;
        if (model.ApprovalAccepted) Return?.Invoke();
        else if (TopLevel.GetTopLevel(this) is Shell shell)
        {
            if (string.IsNullOrEmpty(model.Message) && !string.IsNullOrEmpty(model.Outcome))
                shell.ShowToast(model.Outcome, isError: true);
        }
        else ShowToast(string.IsNullOrEmpty(model.Message) ? model.Outcome : model.Message);
    }

    /// <summary>Возвращает список после отмены решения.</summary>
    private void Cancel(object? sender, RoutedEventArgs e)
    {
        if (DataContext is RequestsViewModel { Busy: false } model)
        {
            HideToast();
            model.Message = "";
            Return?.Invoke();
        }
    }
}
