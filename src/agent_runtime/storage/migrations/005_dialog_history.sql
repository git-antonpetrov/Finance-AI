CREATE TABLE conversations.dialog_history (
    sequence_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    client_id TEXT NOT NULL CHECK (client_id ~ '[^[:space:]]'),
    thread_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    request_id BYTEA NOT NULL CHECK (octet_length(request_id) = 32),
    kind TEXT NOT NULL CHECK (kind IN ('submission', 'result')),
    payload security.encrypted_payload NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (client_id, task_id, kind)
);
CREATE INDEX dialog_history_owner_time ON conversations.dialog_history (client_id, created_at DESC, sequence_id DESC);
CREATE INDEX dialog_history_thread_time ON conversations.dialog_history (client_id, thread_id, created_at, sequence_id);

CREATE TABLE operations.unresolved_decisions (
    client_id TEXT NOT NULL CHECK (client_id ~ '[^[:space:]]'),
    decision_id TEXT NOT NULL CHECK (decision_id ~ '[^[:space:]]'),
    thread_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'unresolved' CHECK (status IN ('unresolved', 'resolved')),
    payload security.encrypted_payload NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (client_id, decision_id)
);
CREATE INDEX unresolved_decisions_owner ON operations.unresolved_decisions (client_id, status, created_at);

CREATE TABLE analytics.cards (
    client_id TEXT NOT NULL CHECK (client_id ~ '[^[:space:]]'),
    card_id TEXT NOT NULL CHECK (card_id ~ '[^[:space:]]'),
    thread_id TEXT,
    payload security.encrypted_payload NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (client_id, card_id)
);
CREATE INDEX analytics_cards_owner_time ON analytics.cards (client_id, created_at DESC);
