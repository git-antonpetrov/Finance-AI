using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using FinanceAI.Core.Account;

namespace FinanceAI.Core.Transport;

[JsonSerializable(typeof(EnrollmentState))]
[JsonSerializable(typeof(JsonElement))]
[JsonSerializable(typeof(JsonObject))]
[JsonSerializable(typeof(TokenPair))]
internal sealed partial class TransportJson : JsonSerializerContext;

public interface IProtectedStore
{
    Task<byte[]?> ReadAsync(string name);
    Task WriteAsync(string name, byte[]? data);
}

public interface IKeyStore
{
    IDeviceKey Open(Guid alias, bool create);
    void Delete(Guid alias);
}

public sealed record EnrollmentState(Guid Alias, string Phase, Guid StartId, byte[]? StartBody,
    DeviceLeaf? Leaf = null, Guid? DeviceId = null);

public sealed class EnrollmentClient : IDisposable
{
    private const string Pending = "enrollment";
    private const string Current = "device";
    private readonly UserApi bootstrap;
    private readonly Endpoints endpoints;
    private readonly IKeyStore keys;
    private readonly IProtectedStore store;

    public EnrollmentClient(Endpoints endpoints, IKeyStore keys, IProtectedStore store)
        : this(endpoints, keys, store, UserApi.Bootstrap(endpoints)) { }

    internal EnrollmentClient(Endpoints endpoints, IKeyStore keys, IProtectedStore store, UserApi bootstrap)
    {
        this.endpoints = endpoints;
        this.keys = keys;
        this.store = store;
        this.bootstrap = bootstrap;
    }
    private readonly SemaphoreSlim gate = new(1);

    private async Task<EnrollmentState?> ReadAsync(string slot) =>
        await store.ReadAsync(slot) is { } data ? JsonSerializer.Deserialize(data, TransportJson.Default.EnrollmentState) : null;

    private Task SaveAsync(EnrollmentState state) =>
        store.WriteAsync(Pending, JsonSerializer.SerializeToUtf8Bytes(state, TransportJson.Default.EnrollmentState));

    public async Task<EnrollmentState> PrepareAsync(CancellationToken cancellation, bool replace = false)
    {
        await gate.WaitAsync(cancellation);
        try
        {
            if (await ReadAsync(Pending) is { } pending)
                return pending;
            if (!replace && await ReadAsync(Current) is { } current && current.Leaf?.NotAfter > DateTimeOffset.UtcNow)
                return current;
            var state = new EnrollmentState(Guid.NewGuid(), "new", Guid.NewGuid(), null);
            using var key = keys.Open(state.Alias, true);
            DeviceSignature.CreateCsr(key);
            await SaveAsync(state);
            return state;
        }
        finally { gate.Release(); }
    }

    // После обрыва разрешён только status. Повтор start требует подтверждённого 404.
    public async Task<JsonElement> StepAsync(string step, JsonObject fields, CancellationToken cancellation)
    {
        await gate.WaitAsync(cancellation);
        try
        {
            var state = await ReadAsync(Pending) ?? throw new InvalidOperationException();
            using var key = keys.Open(state.Alias, false);
            var payload = (JsonObject)fields.DeepClone();
            payload["attempt_id"] = state.Alias.ToString();
            bool status = step == "recover" && fields["action"]?.GetValue<string>() == "status";
            if (state.DeviceId != null || (state.Phase is "uncertain" or "issuing" && !status) || state.Phase == "bound")
                throw new InvalidOperationException("Check enrollment status first.");

            Guid id = Guid.NewGuid();
            byte[] body;
            if (step == "start")
            {
                if (state.Phase is not ("new" or "missing"))
                    throw new InvalidOperationException();
                payload["csr"] = DeviceSignature.CreateCsr(key);
                id = state.StartId;
                body = state.StartBody ?? JsonSerializer.SerializeToUtf8Bytes(payload, TransportJson.Default.JsonObject);
                state = state with { StartBody = body };
            }
            else
            {
                if (step is not ("verify" or "complete" or "recover") || state.Phase == "new")
                    throw new InvalidOperationException();
                body = JsonSerializer.SerializeToUtf8Bytes(payload, TransportJson.Default.JsonObject);
            }
            await SaveAsync(state with { Phase = "uncertain" });
            using var response = await bootstrap.SendAsync(HttpMethod.Post, "/enroll/v1/" + step,
                id, body, null, cancellation, key);
            if (status && response.StatusCode == HttpStatusCode.NotFound && state.StartBody != null)
                await SaveAsync(state with { Phase = "missing" });
            if (!response.IsSuccessStatusCode)
                throw await AccountFault.FromAsync(response, cancellation);
            return await AcceptAsync(response, state, key, cancellation);
        }
        finally { gate.Release(); }
    }

    public async Task<JsonElement> RenewAsync(UserApi authenticated, string bearer, CancellationToken cancellation)
    {
        await gate.WaitAsync(cancellation);
        try
        {
            var current = await ReadAsync(Current);
            if (current?.DeviceId == null || current.Leaf == null || current.Leaf.NotAfter <= DateTimeOffset.UtcNow)
                throw new InvalidOperationException("A current device is required.");
            var pending = await ReadAsync(Pending);
            if (pending != null && (pending.DeviceId != current.DeviceId ||
                pending.Phase is not ("renewing" or "issuing")))
                throw new InvalidOperationException("Another attempt is pending.");

            var state = pending ?? new EnrollmentState(Guid.NewGuid(), "renewing", Guid.NewGuid(),
                null, DeviceId: current.DeviceId);
            using var key = keys.Open(state.Alias, pending == null);
            var payload = new JsonObject { ["attempt_id"] = state.Alias.ToString() };
            if (pending == null)
            {
                payload["csr"] = DeviceSignature.CreateCsr(key);
                await SaveAsync(state);
            }
            byte[] body = JsonSerializer.SerializeToUtf8Bytes(payload, TransportJson.Default.JsonObject);
            using var response = await authenticated.SendAsync(HttpMethod.Post,
                pending == null ? "/user/v1/devices/renew" : "/user/v1/devices/status",
                pending == null ? state.StartId : Guid.NewGuid(), body, bearer, cancellation,
                pending == null ? key : null);
            if (!response.IsSuccessStatusCode)
                throw await AccountFault.FromAsync(response, cancellation);
            return await AcceptAsync(response, state, key, cancellation);
        }
        finally { gate.Release(); }
    }

    private async Task<JsonElement> AcceptAsync(HttpResponseMessage response, EnrollmentState state,
        IDeviceKey key, CancellationToken cancellation)
    {
        var result = JsonSerializer.Deserialize(await response.Content.ReadAsByteArrayAsync(cancellation), TransportJson.Default.JsonElement);
        if (result.GetProperty("attempt_id").GetGuid() != state.Alias)
            throw new InvalidDataException();
        string phase = result.GetProperty("state").GetString() ?? throw new InvalidDataException();
        state = state with { Phase = phase, StartBody = null };
        if (phase == "bound")
        {
            var leaf = new DeviceLeaf(result.GetProperty("certificate").GetString()!,
                result.GetProperty("fingerprint").GetString()!, result.GetProperty("not_after").GetDateTimeOffset());
            using var check = UserApi.Connect(endpoints, key, leaf);
            Guid device = result.GetProperty("device_id").GetGuid();
            if (state.DeviceId != null && device != state.DeviceId)
                throw new InvalidDataException();
            state = state with { Leaf = leaf, DeviceId = device };
        }
        if (phase == "cancelled")
        {
            await store.WriteAsync(Pending, null);
            keys.Delete(state.Alias);
        }
        else
            await SaveAsync(state);
        return result;
    }

    /// <summary>Возвращает сохранённую попытку или текущее устройство без создания нового ключа.</summary>
    public async Task<EnrollmentState?> PeekAsync(bool pending) => await ReadAsync(pending ? Pending : Current);

    public async Task<UserApi> OpenAsync(bool candidate)
    {
        var state = await ReadAsync(candidate ? Pending : Current);
        if (state?.Leaf == null || state.Phase != "bound")
            throw new InvalidOperationException("A bound device is required.");
        using var key = keys.Open(state.Alias, false);
        return UserApi.Connect(endpoints, key, state.Leaf);
    }

    public async Task PromoteAfterLoginAsync(Guid alias, string accessToken, CancellationToken cancellation)
    {
        await gate.WaitAsync(cancellation);
        try
        {
            var next = await ReadAsync(Pending);
            if (next?.Leaf == null || next.Alias != alias)
                throw new InvalidOperationException();
            using var candidate = await OpenAsync(true);
            using var profile = await candidate.SendAsync(HttpMethod.Get, "/user/v1/profile",
                Guid.NewGuid(), null, accessToken, cancellation);
            profile.EnsureSuccessStatusCode();
            var owner = JsonSerializer.Deserialize(await profile.Content.ReadAsByteArrayAsync(cancellation),
                TransportJson.Default.JsonElement);
            if (string.IsNullOrWhiteSpace(owner.GetProperty("subject").GetString()))
                throw new InvalidDataException();
            var old = await ReadAsync(Current);
            await store.WriteAsync(Current, JsonSerializer.SerializeToUtf8Bytes(next, TransportJson.Default.EnrollmentState));
            await store.WriteAsync(Pending, null);
            if (old != null && old.Alias != alias)
                keys.Delete(old.Alias);
        }
        finally { gate.Release(); }
    }

    public void Dispose() => bootstrap.Dispose();
}
