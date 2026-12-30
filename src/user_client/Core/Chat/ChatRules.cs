namespace FinanceAI.Core.Chat;

/// <summary>Проверяет текст сообщения по правилам клиентского контракта.</summary>
public static class ChatRules
{
    public const int MessageMax = 8192;

    /// <summary>Считает Unicode-скаляры без нормализации и обрезки.</summary>
    public static int ScalarCount(string value) => value.EnumerateRunes().Count();

    /// <summary>Пустое по смыслу сообщение и превышение предела запрещены. Вставка не обрезается.</summary>
    public static bool IsMessage(string? value) =>
        value != null && !string.IsNullOrWhiteSpace(value) && ScalarCount(value) is >= 1 and <= MessageMax;

    /// <summary>Проверяет предел страницы курсорной выборки.</summary>
    public static bool IsLimit(int limit) => limit is >= 1 and <= 50;
}
