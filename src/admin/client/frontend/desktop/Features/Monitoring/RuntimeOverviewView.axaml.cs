using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.VisualTree;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает обзор ядра с визуальным деревом и сужает сетку плиток в узком окне.</summary>
internal sealed partial class RuntimeOverviewView : UserControl
{
    public RuntimeOverviewView()
    {
        InitializeComponent();
        SizeChanged += (_, args) => ArrangeTiles(args.NewSize.Width);
    }

    /// <summary>Ставит три, две или одну колонку плиток в зависимости от ширины обзора.</summary>
    private void ArrangeTiles(double width)
    {
        int columns = width < 420 ? 1 : width < 700 ? 2 : 3;
        foreach (var grid in this.GetVisualDescendants().OfType<UniformGrid>())
            grid.Columns = columns;
    }
}
