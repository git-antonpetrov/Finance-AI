using FinanceAI.Core.Analytics;

namespace FinanceAI.Core.Chat;

/// <summary>Краткая запись списка диалогов.</summary>
public sealed record DialogPreview(Guid ThreadId, DateTimeOffset UpdatedAt, string Preview);

/// <summary>Условия проекта операции. Отсутствующее поле остаётся пустым.</summary>
public sealed record DecisionTerms(
    string? Action,
    string? Recipient,
    string? Amount,
    string? Currency,
    string? Fee,
    string? Conditions,
    string? Risk)
{
    /// <summary>Для денежного действия обязательны получатель, сумма, валюта и комиссия.</summary>
    public bool MonetaryComplete =>
        !string.IsNullOrWhiteSpace(Action) &&
        !string.IsNullOrWhiteSpace(Recipient) &&
        ValueFormatter.IsAmount(Amount) &&
        Currency is { Length: 3 } && Currency.All(letter => letter is >= 'A' and <= 'Z') &&
        ValueFormatter.IsAmount(Fee);
}

/// <summary>Предметный исход после сверки.</summary>
public sealed record DecisionOutcome(string Status, string Text);

/// <summary>Редакция решения из истории или выборки нерешённых операций.</summary>
public sealed record DecisionRecord(
    Guid ThreadId,
    Guid MessageId,
    string OperationId,
    string DraftHash,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    DecisionTerms Terms,
    string State,
    Guid? RequestId,
    Guid? TaskId,
    DecisionOutcome? Outcome)
{
    /// <summary>Ключ редакции: диалог, операция и хеш проекта.</summary>
    public string RevisionKey => ThreadId.ToString("D") + ":" + OperationId + ":" + DraftHash;
}

/// <summary>Сообщение истории диалога.</summary>
public sealed record ChatMessage(
    Guid MessageId,
    Guid ThreadId,
    Guid TaskId,
    string Role,
    DateTimeOffset CreatedAt,
    string Text,
    string Status,
    DecisionRecord? Decision,
    AnalyticsCard[] Cards);

/// <summary>Квитанция принятой задачи.</summary>
public sealed record TaskReceipt(Guid TaskId, Guid ThreadId, string Status);

/// <summary>Состояние задачи после опроса.</summary>
public sealed record TaskSnapshot(Guid TaskId, Guid ThreadId, string Status, string? Error, JsonElementResult? Result);

/// <summary>Сырой предметный результат задачи без разбора свободного текста в суммы.</summary>
public sealed record JsonElementResult(string Raw);
