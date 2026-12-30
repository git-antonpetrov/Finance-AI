using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Styling;

namespace FinancialAdmin.Desktop;

/// <summary>Отрисовывает точки без соединения разрывов в истории измерений.</summary>
internal sealed class ResourcePlot : Control
{
    private int sampleIndex = -1;

    static ResourcePlot() => AffectsRender<ResourcePlot>(DataContextProperty, BoundsProperty);

    /// <summary>Подписывает перерисовку темы и фокуса; клавиатурный фокус получают только графики истории.</summary>
    public ResourcePlot()
    {
        ActualThemeVariantChanged += (_, _) => InvalidateVisual();
        GotFocus += (_, _) => InvalidateVisual();
        LostFocus += (_, _) => InvalidateVisual();
        DataContextChanged += (_, _) => Focusable = DataContext is ChartPair;
        Focusable = DataContext is ChartPair;
    }

    /// <summary>Рисует сегменты или парные столбцы с областью наведения на полную высоту графика.</summary>
    public override void Render(DrawingContext context)
    {
        IBrush Brush(string key) => (IBrush)this.FindResource(ActualThemeVariant, key)!;
        var accent = Brush("AccentBrush");
        var alert = Brush("FailureBrush");
        var muted = Brush("Muted");
        var empty = Brush("Outline");
        if (IsFocused)
            context.DrawRectangle(null, new Pen(accent, 2), new Rect(Bounds.Size).Deflate(1));
        if (DataContext is UsageMeter meter)
        {
            int count = meter.Segments;
            double step = Bounds.Width / count;
            double gap = Math.Min(2, step / 2);
            for (int i = 0; i < count; i++)
            {
                IBrush fill = i < count * (meter.Percent ?? 0) / 100 ? meter.High ? alert : accent : empty;
                context.FillRectangle(fill, new Rect(i * step + gap / 2, 0, step - gap, Bounds.Height));
            }
            return;
        }
        if (DataContext is not ChartPair pair || !pair.HasSamples) return;
        context.FillRectangle(Brushes.Transparent, new Rect(Bounds.Size));
        double width = Bounds.Width / pair.Columns;
        for (int i = 0; i < pair.Hints.Length; i++)
        {
            double x = (pair.Columns - pair.Hints.Length + i) * width;
            DrawBar(x, pair.First.Samples[i], pair.First.Maximum, accent);
            DrawBar(x + width / 2, pair.Second.Samples[i], pair.Second.Maximum, muted);
        }

        void DrawBar(double left, double? sample, double maximum, IBrush brush)
        {
            if (sample is not double value) return;
            double height = Math.Clamp(Bounds.Height * value / Math.Max(1, maximum), 1, Math.Max(1, Bounds.Height));
            context.FillRectangle(value == 0 ? empty : brush,
                new Rect(left, Bounds.Height - height, width * 0.44, height));
        }
    }

    /// <summary>Показывает подсказку выбранного столбца при движении указателя.</summary>
    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        ShowSample(IndexAt(e.GetPosition(this).X));
    }

    /// <summary>Переключает соседние замеры стрелками и повторяет текст наведения.</summary>
    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (DataContext is not ChartPair pair || pair.Hints.Length == 0) return;
        if (e.Key is not (Key.Left or Key.Right)) return;
        int next = sampleIndex < 0 ? pair.Hints.Length - 1 : sampleIndex + (e.Key == Key.Right ? 1 : -1);
        ShowSample(Math.Clamp(next, 0, pair.Hints.Length - 1));
        e.Handled = true;
    }

    /// <summary>Возвращает индекс столбца под горизонтальной координатой.</summary>
    private int IndexAt(double x)
    {
        if (DataContext is not ChartPair pair || Bounds.Width == 0) return -1;
        return (int)(x * pair.Columns / Bounds.Width) - pair.Columns + pair.Hints.Length;
    }

    /// <summary>Обновляет подсказку и доступное имя текущим замером.</summary>
    private void ShowSample(int index)
    {
        if (DataContext is not ChartPair pair) return;
        sampleIndex = index >= 0 && index < pair.Hints.Length ? index : -1;
        string? hint = sampleIndex >= 0 ? pair.Hints[sampleIndex] : null;
        ToolTip.SetTip(this, hint);
        if (hint != null) Avalonia.Automation.AutomationProperties.SetName(this, hint);
        InvalidateVisual();
    }
}
