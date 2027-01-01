using System.Net;
using System.Text.Json;

namespace FinanceAI.Core.Chat;

/// <summary>Передаёт отказ чата или аналитики с безопасным кодом.</summary>
public sealed class ChatFault : Exception
{
    public int Status { get; }
    public string Detail { get; }

    public ChatFault(int status, string detail) : base(PublicMessage(status, detail))
    {
        Status = status;
        Detail = detail;
    }

    /// <summary>Читает detail ответа. Неизвестное тело заменяет общим отказом.</summary>
    public static async Task<ChatFault> FromAsync(HttpResponseMessage response, CancellationToken cancellation)
    {
        string detail = "unavailable";
        try
        {
            var json = JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsByteArrayAsync(cancellation));
            if (json.ValueKind == JsonValueKind.Object && json.TryGetProperty("detail", out var value) &&
                value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 } text)
                detail = text;
        }
        catch (JsonException) { }
        return new((int)response.StatusCode, detail);
    }

    /// <summary>Возвращает понятное сообщение без внутренних причин.</summary>
    public static string PublicMessage(int status, string detail)
    {
        if (status == 409 && detail == "cursor_stale")
            return "Список изменился. Данные будут загружены заново.";
        if (status == 409 && detail == "incomplete_terms")
            return "Подтверждение недоступно: в проекте нет полных условий операции.";
        if (status == 409 && detail == "decision_conflict")
            return "Решение по этой редакции уже принято или устарело. Проверь статус.";
        if (status == 409 && detail == "not_cancellable")
            return "Отменить можно только задачу в очереди. Статус будет перечитан.";
        if (status == 503)
            return "Не удалось проверить статус операций.";
        if (status is 401 or 403)
            return "Сессия недоступна. Войди снова.";
        if (status == 404)
            return "Запись недоступна.";
        if (status == 0)
            return "Нет соединения. Состояние сохранено, повтори проверку после восстановления связи.";
        return "Не удалось выполнить запрос. Повтори позже.";
    }

    public bool CursorStale => Status == 409 && Detail == "cursor_stale";
    public bool ReconciliationUnavailable => Status == 503;
}
