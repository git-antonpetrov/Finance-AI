using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using FinanceAI.Core.Transport;

namespace FinanceAI.Core.Chat;

[JsonSerializable(typeof(JsonObject))]
[JsonSerializable(typeof(JsonElement))]
internal sealed partial class ChatJson : JsonSerializerContext;

/// <summary>Отправляет запросы владельца под текущей сессией и повторяет их после общего обновления токена.</summary>
public sealed class OwnerTransport(SessionCoordinator session)
{
    /// <summary>Выполняет POST с JSON-телом и новым или сохранённым идентификатором запроса.</summary>
    public Task<JsonElement> PostAsync(string path, JsonObject body, Guid requestId, CancellationToken cancellation) =>
        SendAsync(HttpMethod.Post, path, JsonSerializer.SerializeToUtf8Bytes(body, ChatJson.Default.JsonObject),
            requestId, cancellation);

    /// <summary>Выполняет POST без тела.</summary>
    public Task<JsonElement> PostEmptyAsync(string path, Guid requestId, CancellationToken cancellation) =>
        SendAsync(HttpMethod.Post, path, null, requestId, cancellation);

    /// <summary>Читает задачу владельца.</summary>
    public Task<JsonElement> GetAsync(string path, CancellationToken cancellation) =>
        SendAsync(HttpMethod.Get, path, null, Guid.NewGuid(), cancellation);

    /// <summary>Отправляет заранее записанные байты, сохраняя идентификатор повтора.</summary>
    public Task<JsonElement> PostBytesAsync(string path, byte[] body, Guid requestId, CancellationToken cancellation) =>
        SendAsync(HttpMethod.Post, path, body, requestId, cancellation);

    private Task<JsonElement> SendAsync(HttpMethod method, string path, byte[]? body, Guid requestId,
        CancellationToken cancellation) =>
        session.RunAsync(async (api, tokens, token) =>
        {
            using var response = await DispatchAsync(api, method, path, body, requestId, tokens, token);
            if (response.StatusCode == HttpStatusCode.Unauthorized)
            {
                var next = await session.RefreshAsync(tokens, token);
                using var retry = await DispatchAsync(api, method, path, body, requestId, next, token);
                return await ReadAsync(retry, token);
            }
            return await ReadAsync(response, token);
        }, cancellation);

    private static async Task<HttpResponseMessage> DispatchAsync(UserApi api, HttpMethod method, string path,
        byte[]? body, Guid requestId, TokenPair tokens, CancellationToken cancellation)
    {
        try
        {
            return await api.SendAsync(method, path, requestId, body, tokens.Access, cancellation);
        }
        catch (Exception ex) when (ex is HttpRequestException or System.Security.Authentication.AuthenticationException)
        {
            throw new ChatFault(0, "offline");
        }
    }

    private static async Task<JsonElement> ReadAsync(HttpResponseMessage response, CancellationToken cancellation)
    {
        if (!response.IsSuccessStatusCode)
            throw await ChatFault.FromAsync(response, cancellation);
        if (response.StatusCode == HttpStatusCode.NoContent)
            return default;
        byte[] payload = await response.Content.ReadAsByteArrayAsync(cancellation);
        if (payload.Length == 0)
            return default;
        return JsonSerializer.Deserialize<JsonElement>(payload);
    }
}
