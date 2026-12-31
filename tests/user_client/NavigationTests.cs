using FinanceAI.Core;
using Xunit;

namespace FinanceAI.Tests;

public class NavigationTests
{
    [Theory]
    [InlineData(320, true, false, false, true, 520)]
    [InlineData(390, true, false, false, true, 520)]
    [InlineData(1024, true, false, false, true, 520)]
    [InlineData(768, false, false, false, true, 520)]
    [InlineData(899, false, true, false, false, 72)]
    [InlineData(768, false, true, true, false, 200)]
    [InlineData(900, false, false, false, false, 200)]
    [InlineData(1199, false, true, false, false, 200)]
    [InlineData(1200, false, true, false, false, 232)]
    [InlineData(1440, false, true, false, false, 232)]
    public void LayoutFollowsIdiomAndWindow(int width, bool phone, bool desktop, bool expanded,
        bool bottom, int extent)
    {
        var layout = NavigationLayout.For(width, phone, desktop, expanded);
        Assert.Equal(bottom, layout.Bottom);
        Assert.Equal(extent, layout.Width);
        Assert.Equal(extent == 72, layout.Collapsed);
    }
}
