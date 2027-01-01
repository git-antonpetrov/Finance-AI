using System.Text.Json;
using FinanceAI.Core.Analytics;

namespace FinanceAI.Core.Chat;

/// <summary>Разбирает диалоги, историю, решения и квитанции по контракту.</summary>
public static class ChatParser
{
    /// <summary>Читает страницу списка диалогов.</summary>
    public static CursorPage<DialogPreview> Dialogs(JsonElement json)
    {
        AnalyticsParser.RequireKeys(json, "items", "next_cursor");
        var items = json.GetProperty("items").EnumerateArray().Select(Dialog).ToArray();
        return new(items, AnalyticsParser.Cursor(json.GetProperty("next_cursor")));
    }

    /// <summary>Читает страницу истории.</summary>
    public static CursorPage<ChatMessage> History(JsonElement json)
    {
        AnalyticsParser.RequireKeys(json, "items", "next_cursor");
        var items = json.GetProperty("items").EnumerateArray().Select(Message).ToArray();
        return new(items, AnalyticsParser.Cursor(json.GetProperty("next_cursor")));
    }

    /// <summary>Читает страницу нерешённых операций.</summary>
    public static CursorPage<DecisionRecord> Decisions(JsonElement json)
    {
        AnalyticsParser.RequireKeys(json, "items", "next_cursor");
        var items = json.GetProperty("items").EnumerateArray().Select(Decision).ToArray();
        return new(items, AnalyticsParser.Cursor(json.GetProperty("next_cursor")));
    }

    /// <summary>Читает квитанцию 201/202.</summary>
    public static TaskReceipt Receipt(JsonElement json)
    {
        AnalyticsParser.RequireKeys(json, "task_id", "thread_id", "status");
        return new(json.GetProperty("task_id").GetGuid(), json.GetProperty("thread_id").GetGuid(),
            json.GetProperty("status").GetString() ?? "");
    }

    /// <summary>Читает созданный диалог.</summary>
    public static Guid CreatedDialog(JsonElement json)
    {
        AnalyticsParser.RequireKeys(json, "thread_id");
        return json.GetProperty("thread_id").GetGuid();
    }

    /// <summary>Читает состояние задачи. Предметный исход не выводится из статуса очереди.</summary>
    public static TaskSnapshot Task(JsonElement json)
    {
        AnalyticsParser.RequireKeys(json, "task_id", "thread_id", "status");
        string? error = json.TryGetProperty("error", out var errorValue) && errorValue.ValueKind == JsonValueKind.String
            ? errorValue.GetString() : null;
        JsonElementResult? result = null;
        if (json.TryGetProperty("result", out var resultValue) && resultValue.ValueKind is not JsonValueKind.Null and not JsonValueKind.Undefined)
            result = new(resultValue.GetRawText());
        return new(json.GetProperty("task_id").GetGuid(), json.GetProperty("thread_id").GetGuid(),
            json.GetProperty("status").GetString() ?? "", error, result);
    }

    private static DialogPreview Dialog(JsonElement json)
    {
        AnalyticsParser.RequireKeys(json, "thread_id", "updated_at", "preview");
        return new(json.GetProperty("thread_id").GetGuid(), json.GetProperty("updated_at").GetDateTimeOffset(),
            json.GetProperty("preview").GetString() ?? "");
    }

    private static ChatMessage Message(JsonElement json)
    {
        AnalyticsParser.RequireKeys(json, "message_id", "thread_id", "task_id", "role", "created_at", "text", "status",
            "decision", "cards");
        var decision = json.GetProperty("decision");
        var cards = json.GetProperty("cards").EnumerateArray().Select(AnalyticsParser.Card).ToArray();
        return new(
            json.GetProperty("message_id").GetGuid(),
            json.GetProperty("thread_id").GetGuid(),
            json.GetProperty("task_id").GetGuid(),
            json.GetProperty("role").GetString() ?? "",
            json.GetProperty("created_at").GetDateTimeOffset(),
            json.GetProperty("text").GetString() ?? "",
            json.GetProperty("status").GetString() ?? "",
            decision.ValueKind == JsonValueKind.Null ? null : Decision(decision),
            cards);
    }

    /// <summary>Читает решение. Условия берутся только из terms, не из текста сообщения.</summary>
    public static DecisionRecord Decision(JsonElement json)
    {
        AnalyticsParser.RequireKeys(json, "thread_id", "message_id", "operation_id", "draft_hash", "created_at",
            "expires_at", "terms", "state", "request_id", "task_id", "outcome");
        var outcome = json.GetProperty("outcome");
        return new(
            json.GetProperty("thread_id").GetGuid(),
            json.GetProperty("message_id").GetGuid(),
            json.GetProperty("operation_id").GetString() ?? "",
            json.GetProperty("draft_hash").GetString() ?? "",
            json.GetProperty("created_at").GetDateTimeOffset(),
            json.GetProperty("expires_at").GetDateTimeOffset(),
            Terms(json.GetProperty("terms")),
            json.GetProperty("state").GetString() ?? "",
            OptionalGuid(json.GetProperty("request_id")),
            OptionalGuid(json.GetProperty("task_id")),
            outcome.ValueKind == JsonValueKind.Null ? null : Outcome(outcome));
    }

    private static DecisionTerms Terms(JsonElement json)
    {
        AnalyticsParser.RequireKeys(json, "action", "recipient", "amount", "currency", "fee", "conditions", "risk");
        return new(Text(json, "action"), Text(json, "recipient"), Text(json, "amount"), Text(json, "currency"),
            Text(json, "fee"), Text(json, "conditions"), Text(json, "risk"));
    }

    private static DecisionOutcome Outcome(JsonElement json)
    {
        AnalyticsParser.RequireKeys(json, "status", "text");
        return new(json.GetProperty("status").GetString() ?? "", json.GetProperty("text").GetString() ?? "");
    }

    private static string? Text(JsonElement json, string name)
    {
        var value = json.GetProperty(name);
        return value.ValueKind == JsonValueKind.Null ? null : value.GetString();
    }

    private static Guid? OptionalGuid(JsonElement json) =>
        json.ValueKind == JsonValueKind.Null ? null : json.GetGuid();
}
