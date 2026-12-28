-- Срок действия, тариф и режимы входят в аутентифицированное содержимое снимка.
CREATE TABLE operations.entitlement_versions (
    client_id TEXT NOT NULL CHECK (client_id ~ '[^[:space:]]'),
    version BIGINT NOT NULL CHECK (version > 0),
    snapshot_id TEXT NOT NULL CHECK (snapshot_id ~ '[^[:space:]]'),
    payload security.encrypted_payload NOT NULL,
    PRIMARY KEY (client_id, version),
    UNIQUE (client_id, snapshot_id)
);

CREATE TABLE analytics.consultation_counters (
    client_id TEXT NOT NULL CHECK (client_id ~ '[^[:space:]]'),
    quota_day DATE NOT NULL CHECK (isfinite(quota_day)),
    reserved INTEGER NOT NULL DEFAULT 0 CHECK (reserved >= 0),
    consumed INTEGER NOT NULL DEFAULT 0 CHECK (consumed >= 0),
    PRIMARY KEY (client_id, quota_day),
    CHECK (reserved + consumed <= 5)
);

CREATE TABLE analytics.consultation_reservations (
    client_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id ~ '[^[:space:]]'),
    fingerprint BYTEA NOT NULL CHECK (octet_length(fingerprint) = 32),
    task_id TEXT NOT NULL,
    quota_day DATE NOT NULL,
    fence BIGINT NOT NULL CHECK (fence > 0),
    status TEXT NOT NULL DEFAULT 'reserved' CHECK (status IN ('reserved', 'consumed', 'released')),
    PRIMARY KEY (client_id, request_id),
    UNIQUE (client_id, task_id),
    FOREIGN KEY (client_id, task_id) REFERENCES jobs.scheduled_tasks (client_id, task_id),
    FOREIGN KEY (client_id, quota_day) REFERENCES analytics.consultation_counters (client_id, quota_day)
);
