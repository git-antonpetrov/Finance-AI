using FinanceAI.Core.Analytics;
using FinanceAI.Features.Account;
using Microsoft.Maui.Graphics;

namespace FinanceAI.Features.Analytics;

/// <summary>Рисует столбцы одной валюты и позволяет выбрать точку касанием, указателем или кнопками.</summary>
internal sealed class InteractiveChart : VerticalStackLayout
{
    private readonly ChartDrawable drawable = new();
    private readonly GraphicsView canvas;
    private readonly Label readout;
    private readonly HorizontalStackLayout keys = new() { Spacing = 8 };
    private ChartSelection selection = new();
    private readonly double height;

    public InteractiveChart(double height)
    {
        this.height = height;
        Spacing = 8;
        canvas = new GraphicsView
        {
            Drawable = drawable,
            HeightRequest = height,
            MinimumHeightRequest = height
        };
        readout = AccountChrome.Text("Точка не выбрана.", 16, "Ink");
        SemanticProperties.SetDescription(canvas, "График сумм выбранной валюты");
        canvas.StartInteraction += (_, args) => Pick(args.Touches.FirstOrDefault());
        canvas.DragInteraction += (_, args) => Pick(args.Touches.FirstOrDefault());
        var pointer = new PointerGestureRecognizer();
        pointer.PointerMoved += (_, args) =>
        {
            if (args.GetPosition(canvas) is { } point)
                Pick(new PointF((float)point.X, (float)point.Y));
        };
        canvas.GestureRecognizers.Add(pointer);
        var previous = AccountChrome.Action("Предыдущая точка");
        var next = AccountChrome.Action("Следующая точка");
        previous.Clicked += (_, _) => Move(-1);
        next.Clicked += (_, _) => Move(1);
        keys.Add(previous);
        keys.Add(next);
        Add(canvas);
        Add(readout);
        Add(keys);
    }

    /// <summary>Назначает серию и обновляет расшифровку.</summary>
    public void Bind(ChartSeries? series, ChartSelection state)
    {
        selection = state;
        selection.Bind(series);
        drawable.Series = series;
        drawable.Selected = selection.Index;
        canvas.Invalidate();
        readout.Text = selection.Readout;
        SemanticProperties.SetDescription(readout, selection.Readout);
        canvas.HeightRequest = height;
    }

    private void Pick(PointF? point)
    {
        if (point == null || canvas.Width <= 0)
            return;
        selection.SelectNearest(point.Value.X, canvas.Width);
        drawable.Selected = selection.Index;
        canvas.Invalidate();
        readout.Text = selection.Readout;
        SemanticProperties.SetDescription(readout, selection.Readout);
    }

    private void Move(int delta)
    {
        selection.Move(delta);
        drawable.Selected = selection.Index;
        canvas.Invalidate();
        readout.Text = selection.Readout;
        SemanticProperties.SetDescription(readout, selection.Readout);
    }
}

/// <summary>Рисует столбцы без сетки и без подписи значения на каждой точке.</summary>
internal sealed class ChartDrawable : IDrawable
{
    public ChartSeries? Series { get; set; }
    public int Selected { get; set; } = -1;

    public void Draw(ICanvas canvas, RectF dirtyRect)
    {
        canvas.SaveState();
        if (Series == null || Series.Points.Length == 0)
        {
            canvas.RestoreState();
            return;
        }
        bool dark = Application.Current?.RequestedTheme == AppTheme.Dark;
        Color accent = dark ? Color.FromArgb("#B6E4B0") : Color.FromArgb("#286230");
        Color muted = dark ? Color.FromArgb("#A4ACAC") : Color.FromArgb("#536161");
        Color ink = dark ? Color.FromArgb("#EFF1F1") : Color.FromArgb("#182020");
        float pad = 8;
        float label = 36;
        float width = dirtyRect.Width - pad * 2;
        float height = dirtyRect.Height - pad * 2 - label;
        decimal max = Series.Points.Max(point => Math.Abs(point.Magnitude));
        if (max == 0)
            max = 1;
        float slot = width / Series.Points.Length;
        canvas.FontSize = 11;
        canvas.FontColor = ink;
        for (int i = 0; i < Series.Points.Length; i++)
        {
            var point = Series.Points[i];
            float barHeight = (float)(Math.Abs(point.Magnitude) / max) * (height - 4);
            float x = pad + i * slot + slot * 0.2f;
            float barWidth = slot * 0.6f;
            float y = pad + height - barHeight;
            canvas.FillColor = i == Selected ? accent : muted;
            canvas.FillRoundedRectangle(x, y, barWidth, Math.Max(2, barHeight), 4);
            canvas.DrawString(Wrap(point.Label), pad + i * slot, pad + height + 2, slot, label, HorizontalAlignment.Center,
                VerticalAlignment.Top);
        }
        canvas.RestoreState();
    }

    private static string Wrap(string label) =>
        label.Length <= 12 ? label : label[..11] + "…";
}
