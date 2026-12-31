using System.Text.Json;
using System.Text.RegularExpressions;

namespace FinanceAI.Core.Analytics;

/// <summary>Разбирает карточки и страницы аналитики по замороженному контракту.</summary>
public static partial class AnalyticsParser
{
    [GeneratedRegex("^[A-Z]{3}$")]
    private static partial Regex CurrencyPattern();

    /// <summary>Читает страницу ленты аналитики.</summary>
    public static CursorPage<AnalyticsCard> Page(JsonElement json)
    {
        RequireKeys(json, "items", "next_cursor");
        var items = json.GetProperty("items").EnumerateArray().Select(Card).ToArray();
        return new(items, Cursor(json.GetProperty("next_cursor")));
    }

    /// <summary>Читает карточку. Неизвестная версия сохраняет fallback и не разбирает отчёт.</summary>
    public static AnalyticsCard Card(JsonElement json)
    {
        RequireKeys(json, "version", "card_id", "thread_id", "message_id", "generated_at", "fallback", "report");
        int version = json.GetProperty("version").GetInt32();
        var reportElement = json.GetProperty("report");
        AnalyticsReport? report = null;
        if (version == AnalyticsCard.SupportedVersion && reportElement.ValueKind == JsonValueKind.Object)
            report = Report(reportElement);
        return new(
            version,
            json.GetProperty("card_id").GetGuid(),
            json.GetProperty("thread_id").GetGuid(),
            json.GetProperty("message_id").GetGuid(),
            Stamp(json.GetProperty("generated_at")),
            json.GetProperty("fallback").GetString() ?? "",
            report);
    }

    /// <summary>Читает отчёт версии 1. Отсутствующие суммы не заменяются нулём.</summary>
    public static AnalyticsReport Report(JsonElement json)
    {
        RequireKeys(json, "scenario", "sources", "is_partial", "coverage_note", "warnings");
        string scenario = json.GetProperty("scenario").GetString() ?? throw new InvalidDataException();
        var sources = json.GetProperty("sources").EnumerateArray().Select(Source).ToArray();
        var warnings = json.GetProperty("warnings").EnumerateArray().Select(item => item.GetString() ?? "").ToArray();
        IReadOnlyDictionary<string, CurrencyTotals>? totals = null;
        ReportPeriod? period = null;
        IReadOnlyDictionary<string, CurrencyFlows>? flows = null;
        IReadOnlyDictionary<string, IReadOnlyDictionary<string, OperationBucket>>? pending = null;
        string[]? unclassified = null;
        IReadOnlyDictionary<string, string>? revaluation = null;
        if (scenario == "summary")
        {
            RequireKeys(json, "totals_by_currency");
            totals = Totals(json.GetProperty("totals_by_currency"));
        }
        else if (scenario == "period_report")
        {
            RequireKeys(json, "period", "flows_by_currency", "non_completed_operations", "unclassified", "market_revaluation");
            period = Period(json.GetProperty("period"));
            flows = Flows(json.GetProperty("flows_by_currency"));
            pending = Pending(json.GetProperty("non_completed_operations"));
            unclassified = json.GetProperty("unclassified").EnumerateArray().Select(item => item.GetString() ?? "").ToArray();
            var market = json.GetProperty("market_revaluation");
            revaluation = market.ValueKind == JsonValueKind.Null ? null : Amounts(market);
        }
        else
            throw new InvalidDataException("Unknown analytics scenario.");
        return new(scenario, sources, json.GetProperty("is_partial").GetBoolean(),
            json.GetProperty("coverage_note").GetString() ?? "", warnings, totals, period, flows, pending,
            unclassified, revaluation);
    }

    /// <summary>Проверяет обязательные ключи объекта.</summary>
    public static void RequireKeys(JsonElement json, params string[] keys)
    {
        if (json.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException();
        var actual = json.EnumerateObject().Select(item => item.Name).ToHashSet(StringComparer.Ordinal);
        foreach (string key in keys)
            if (!actual.Contains(key))
                throw new InvalidDataException();
    }

    /// <summary>Читает непрозрачный курсор или его отсутствие.</summary>
    public static string? Cursor(JsonElement json)
    {
        if (json.ValueKind == JsonValueKind.Null)
            return null;
        string? value = json.GetString();
        if (string.IsNullOrEmpty(value) || value.Length > 512)
            throw new InvalidDataException();
        return value;
    }

    private static AnalyticsSource Source(JsonElement json)
    {
        RequireKeys(json, "source", "status", "as_of");
        var asOf = json.GetProperty("as_of");
        return new(json.GetProperty("source").GetString() ?? "", json.GetProperty("status").GetString() ?? "",
            asOf.ValueKind == JsonValueKind.Null ? null : Stamp(asOf));
    }

    private static ReportPeriod Period(JsonElement json)
    {
        RequireKeys(json, "start_at", "end_at", "timezone");
        return new(Stamp(json.GetProperty("start_at")), Stamp(json.GetProperty("end_at")),
            json.GetProperty("timezone").GetString() ?? "");
    }

    private static Dictionary<string, CurrencyTotals> Totals(JsonElement json)
    {
        var map = new Dictionary<string, CurrencyTotals>(StringComparer.Ordinal);
        foreach (var pair in json.EnumerateObject())
        {
            RequireCurrency(pair.Name);
            RequireKeys(pair.Value, "available_total", "reserved_total", "restricted_total", "investment_total", "total");
            map[pair.Name] = new(
                Amount(pair.Value, "available_total"),
                Amount(pair.Value, "reserved_total"),
                Amount(pair.Value, "restricted_total"),
                Amount(pair.Value, "investment_total"),
                Amount(pair.Value, "total"));
        }
        return map;
    }

    private static Dictionary<string, CurrencyFlows> Flows(JsonElement json)
    {
        var map = new Dictionary<string, CurrencyFlows>(StringComparer.Ordinal);
        foreach (var pair in json.EnumerateObject())
        {
            RequireCurrency(pair.Name);
            RequireKeys(pair.Value, "income", "expense", "commissions", "internal_transfers", "net_cash_flow",
                "internal_breakdown");
            map[pair.Name] = new(
                Amount(pair.Value, "income"),
                Amount(pair.Value, "expense"),
                Amount(pair.Value, "commissions"),
                Amount(pair.Value, "internal_transfers"),
                Amount(pair.Value, "net_cash_flow"),
                Amounts(pair.Value.GetProperty("internal_breakdown")));
        }
        return map;
    }

    private static Dictionary<string, IReadOnlyDictionary<string, OperationBucket>> Pending(JsonElement json)
    {
        var map = new Dictionary<string, IReadOnlyDictionary<string, OperationBucket>>(StringComparer.Ordinal);
        foreach (var currency in json.EnumerateObject())
        {
            RequireCurrency(currency.Name);
            var buckets = new Dictionary<string, OperationBucket>(StringComparer.Ordinal);
            foreach (var status in currency.Value.EnumerateObject())
            {
                RequireKeys(status.Value, "count", "amount");
                buckets[status.Name] = new(status.Value.GetProperty("count").GetInt32(), Amount(status.Value, "amount"));
            }
            map[currency.Name] = buckets;
        }
        return map;
    }

    private static Dictionary<string, string> Amounts(JsonElement json)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var pair in json.EnumerateObject())
        {
            string? amount = pair.Value.GetString();
            if (!ValueFormatter.IsAmount(amount))
                throw new InvalidDataException();
            map[pair.Name] = amount!;
        }
        return map;
    }

    private static string Amount(JsonElement json, string name)
    {
        string? value = json.GetProperty(name).GetString();
        if (!ValueFormatter.IsAmount(value))
            throw new InvalidDataException();
        return value!;
    }

    private static DateTimeOffset Stamp(JsonElement json) => json.GetDateTimeOffset();

    private static void RequireCurrency(string code)
    {
        if (!CurrencyPattern().IsMatch(code))
            throw new InvalidDataException();
    }
}
