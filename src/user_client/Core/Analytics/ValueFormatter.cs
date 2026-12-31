using System.Globalization;
using System.Text.RegularExpressions;

namespace FinanceAI.Core.Analytics;

/// <summary>Форматирует точные десятичные строки для экрана, не меняя исходную точность.</summary>
public static partial class ValueFormatter
{
    [GeneratedRegex(@"^-?[0-9]+(?:\.[0-9]+)?$")]
    private static partial Regex AmountPattern();

    /// <summary>Проверяет сумму контракта: без экспоненты и разделителей групп.</summary>
    public static bool IsAmount(string? value) => value != null && AmountPattern().IsMatch(value);

    /// <summary>Показывает сумму с запятой и кодом валюты, сохраняя все знаки исходной строки.</summary>
    public static string Amount(string amount, string? currency)
    {
        if (!IsAmount(amount))
            throw new InvalidDataException("Amount is not a decimal string.");
        string display = amount.Replace('.', ',');
        return string.IsNullOrEmpty(currency) ? display : display + " " + currency;
    }

    /// <summary>Разбирает сумму только для геометрии графика.</summary>
    public static decimal Magnitude(string amount)
    {
        if (!IsAmount(amount))
            throw new InvalidDataException("Amount is not a decimal string.");
        return decimal.Parse(amount, CultureInfo.InvariantCulture);
    }

    /// <summary>Показывает момент в UTC без потери исходной записи контракта.</summary>
    public static string Stamp(DateTimeOffset value) =>
        value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
}
