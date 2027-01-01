using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using FinanceAI.Core.Analytics;
using FinanceAI.Core.Transport;

namespace FinanceAI.Core.Chat;

/// <summary>Вызывает маршруты диалогов, истории, задач и решений.</summary>
public sealed class ChatClient(OwnerTransport transport, SessionCoordinator session, RequestJournal journal)
{
    public const int DefaultLimit = 20;

    /// <summary>Читает страницу диалогов.</summary>
    public async Task<CursorPage<DialogPreview>> ListDialogsAsync(int limit, string? cursor,
        CancellationToken cancellation)
    {
        if (!ChatRules.IsLimit(limit))
            throw new ArgumentOutOfRangeException(nameof(limit));
        var json = await transport.PostAsync("/user/v1/dialogs/list", PageBody(limit, cursor), Guid.NewGuid(),
            cancellation);
        return ChatParser.Dialogs(json);
    }

    /// <summary>Читает страницу истории диалога.</summary>
    public async Task<CursorPage<ChatMessage>> HistoryAsync(Guid threadId, int limit, string? cursor,
        CancellationToken cancellation)
    {
        if (!ChatRules.IsLimit(limit))
            throw new ArgumentOutOfRangeException(nameof(limit));
        var json = await transport.PostAsync($"/user/v1/dialogs/{threadId:D}/history", PageBody(limit, cursor),
            Guid.NewGuid(), cancellation);
        return ChatParser.History(json);
    }

    /// <summary>Читает страницу нерешённых операций.</summary>
    public async Task<CursorPage<DecisionRecord>> UnresolvedAsync(int limit, string? cursor,
        CancellationToken cancellation)
    {
        if (!ChatRules.IsLimit(limit))
            throw new ArgumentOutOfRangeException(nameof(limit));
        var json = await transport.PostAsync("/user/v1/decisions/unresolved", PageBody(limit, cursor), Guid.NewGuid(),
            cancellation);
        return ChatParser.Decisions(json);
    }

    /// <summary>Создаёт диалог текущего владельца.</summary>
    public async Task<Guid> CreateDialogAsync(CancellationToken cancellation)
    {
        var json = await transport.PostEmptyAsync("/user/v1/dialogs", Guid.NewGuid(), cancellation);
        return ChatParser.CreatedDialog(json);
    }

    /// <summary>Записывает сообщение в журнал и отправляет его. Повтор использует исходные байты и идентификатор.</summary>
    public async Task<TaskReceipt> SendMessageAsync(string subject, Guid threadId, string message,
        CancellationToken cancellation)
    {
        if (!ChatRules.IsMessage(message))
            throw new ArgumentException("Invalid message.");
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(new JsonObject { ["message"] = message },
            ChatJson.Default.JsonObject);
        Guid id = await journal.RecordAsync(subject, threadId, body);
        return await ReplayMessageAsync(subject, id, cancellation);
    }

    /// <summary>Повторяет незавершённую отправку сообщения с исходным идентификатором.</summary>
    public Task<TaskReceipt> ReplayMessageAsync(string subject, Guid requestId, CancellationToken cancellation) =>
        session.RunAsync(async (api, tokens, token) =>
        {
            using var response = await SendJournalAsync(subject, requestId, api, tokens, token);
            if (response.StatusCode == HttpStatusCode.Unauthorized)
            {
                var next = await session.RefreshAsync(tokens, token);
                using var retry = await SendJournalAsync(subject, requestId, api, next, token);
                return await AcceptReceiptAsync(retry, requestId, token);
            }
            return await AcceptReceiptAsync(response, requestId, token);
        }, cancellation);

    /// <summary>Читает задачу.</summary>
    public async Task<TaskSnapshot> ReadTaskAsync(Guid taskId, CancellationToken cancellation)
    {
        var json = await transport.GetAsync($"/user/v1/tasks/{taskId:D}", cancellation);
        return ChatParser.Task(json);
    }

    /// <summary>Отменяет задачу. Поздняя отмена требует повторного чтения статуса.</summary>
    public async Task<TaskSnapshot> CancelTaskAsync(Guid taskId, CancellationToken cancellation)
    {
        try
        {
            var json = await transport.PostEmptyAsync($"/user/v1/tasks/{taskId:D}/cancel", Guid.NewGuid(), cancellation);
            return ChatParser.Task(json);
        }
        catch (ChatFault fault) when (fault.Status == 409)
        {
            return await ReadTaskAsync(taskId, cancellation);
        }
    }

    /// <summary>Отправляет решение один раз с указанным идентификатором запроса.</summary>
    public async Task<TaskReceipt> DecideAsync(Guid threadId, string operationId, string draftHash, bool approved,
        Guid requestId, CancellationToken cancellation)
    {
        var body = new JsonObject
        {
            ["operation_id"] = operationId,
            ["draft_hash"] = draftHash,
            ["approved"] = approved
        };
        var json = await transport.PostAsync($"/user/v1/dialogs/{threadId:D}/decisions", body, requestId, cancellation);
        return ChatParser.Receipt(json);
    }

    public RequestJournal Journal => journal;

    private async Task<HttpResponseMessage> SendJournalAsync(string subject, Guid requestId, UserApi api,
        TokenPair tokens, CancellationToken cancellation)
    {
        try
        {
            return await journal.SendAsync(subject, requestId, api, tokens.Access, cancellation);
        }
        catch (Exception ex) when (ex is HttpRequestException or System.Security.Authentication.AuthenticationException)
        {
            throw new ChatFault(0, "offline");
        }
    }

    private async Task<TaskReceipt> AcceptReceiptAsync(HttpResponseMessage response, Guid requestId,
        CancellationToken cancellation)
    {
        if (!response.IsSuccessStatusCode)
            throw await ChatFault.FromAsync(response, cancellation);
        var json = JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsByteArrayAsync(cancellation));
        var receipt = ChatParser.Receipt(json);
        await journal.ClearAsync(requestId);
        return receipt;
    }

    private static JsonObject PageBody(int limit, string? cursor) => new()
    {
        ["limit"] = limit,
        ["cursor"] = cursor
    };
}
