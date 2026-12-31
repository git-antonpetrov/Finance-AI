namespace FinanceAI.Core.Analytics;

/// <summary>Хранит выбранную точку графика и доступную текстовую расшифровку.</summary>
public sealed class ChartSelection
{
    public ChartSeries? Series { get; private set; }
    public int Index { get; private set; } = -1;

    public ChartPoint? Current =>
        Series != null && Index >= 0 && Index < Series.Points.Length ? Series.Points[Index] : null;

    /// <summary>Текст для чтения с экрана, клавиатуры и указателя.</summary>
    public string Readout => Current is { } point
        ? point.Label + ": " + ValueFormatter.Amount(point.Amount, point.Currency)
        : "Точка не выбрана.";

    /// <summary>Назначает серию и сбрасывает выбор, если точки исчезли.</summary>
    public void Bind(ChartSeries? series)
    {
        Series = series;
        if (series == null || series.Points.Length == 0)
            Index = -1;
        else if (Index >= series.Points.Length)
            Index = series.Points.Length - 1;
    }

    /// <summary>Выбирает точку по индексу.</summary>
    public void Select(int index)
    {
        if (Series == null || index < 0 || index >= Series.Points.Length)
            throw new ArgumentOutOfRangeException(nameof(index));
        Index = index;
    }

    /// <summary>Сдвигает выбор стрелками клавиатуры.</summary>
    public void Move(int delta)
    {
        if (Series == null || Series.Points.Length == 0)
            return;
        int next = Index < 0 ? 0 : Math.Clamp(Index + delta, 0, Series.Points.Length - 1);
        Index = next;
    }

    /// <summary>Выбирает ближайшую точку по горизонтали касания или указателя.</summary>
    public void SelectNearest(double x, double width)
    {
        if (Series == null || Series.Points.Length == 0 || width <= 0)
            return;
        double slot = width / Series.Points.Length;
        int index = Math.Clamp((int)(x / slot), 0, Series.Points.Length - 1);
        Index = index;
    }
}
