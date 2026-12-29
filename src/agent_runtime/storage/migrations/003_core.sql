-- Версия 3. Формат контейнера проверяет БД, а тег и привязку к владельцу проверяет StateCipher.
CREATE DOMAIN security.encrypted_payload AS BYTEA
    CHECK (octet_length(VALUE) >= 34 AND substring(VALUE FROM 1 FOR 6) = decode('50454e433100', 'hex'));

CREATE UNIQUE INDEX thread_owner_pair ON operations.thread_owners (client_id, thread_id);

CREATE TABLE conversations.memory_entries (
    client_id TEXT NOT NULL CHECK (client_id ~ '[^[:space:]]'),
    memory_id TEXT NOT NULL CHECK (memory_id ~ '[^[:space:]]'),
    scope TEXT NOT NULL CHECK (scope IN ('shared', 'agent', 'thread')),
    agent_id TEXT,
    thread_id TEXT,
    provenance security.encrypted_payload NOT NULL,
    payload security.encrypted_payload NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    PRIMARY KEY (client_id, memory_id),
    FOREIGN KEY (client_id, thread_id) REFERENCES operations.thread_owners (client_id, thread_id),
    CHECK ((scope = 'agent') = (agent_id IS NOT NULL)),
    CHECK ((scope = 'thread') = (thread_id IS NOT NULL)),
    CHECK (agent_id ~ '[^[:space:]]' AND thread_id ~ '[^[:space:]]'),
    CHECK (expires_at > created_at)
);
CREATE INDEX memory_lookup ON conversations.memory_entries (client_id, scope, agent_id, thread_id, created_at);
CREATE INDEX memory_expiry ON conversations.memory_entries (expires_at) WHERE expires_at IS NOT NULL;

CREATE TABLE conversations.goals (
    client_id TEXT NOT NULL CHECK (client_id ~ '[^[:space:]]'),
    goal_id TEXT NOT NULL CHECK (goal_id ~ '[^[:space:]]'),
    parent_id TEXT,
    payload security.encrypted_payload NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (client_id, goal_id),
    FOREIGN KEY (client_id, parent_id) REFERENCES conversations.goals (client_id, goal_id),
    CHECK (parent_id <> goal_id)
);
CREATE INDEX goal_children ON conversations.goals (client_id, parent_id);

CREATE TABLE conversations.plan_versions (
    client_id TEXT NOT NULL,
    plan_id TEXT NOT NULL CHECK (plan_id ~ '[^[:space:]]'),
    version BIGINT NOT NULL CHECK (version > 0),
    goal_id TEXT NOT NULL,
    payload security.encrypted_payload NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (client_id, plan_id, version),
    FOREIGN KEY (client_id, goal_id) REFERENCES conversations.goals (client_id, goal_id)
);
CREATE INDEX goal_plans ON conversations.plan_versions (client_id, goal_id, plan_id, version);

CREATE TABLE operations.authority_grants (
    client_id TEXT NOT NULL CHECK (client_id ~ '[^[:space:]]'),
    grant_id TEXT NOT NULL CHECK (grant_id ~ '[^[:space:]]'),
    agent_id TEXT NOT NULL CHECK (agent_id ~ '[^[:space:]]'),
    payload security.encrypted_payload NOT NULL,
    valid_from TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (client_id, grant_id),
    CHECK (expires_at > valid_from)
);
CREATE INDEX active_grants ON operations.authority_grants (client_id, agent_id, expires_at) WHERE revoked_at IS NULL;

-- Строка лимита остаётся точкой блокировки и при отсутствии резервов.
CREATE TABLE operations.limit_buckets (
    client_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    bucket_id TEXT NOT NULL CHECK (bucket_id ~ '[^[:space:]]'),
    payload security.encrypted_payload NOT NULL,
    PRIMARY KEY (client_id, grant_id, bucket_id),
    FOREIGN KEY (client_id, grant_id) REFERENCES operations.authority_grants (client_id, grant_id)
);

CREATE TABLE operations.limit_reservations (
    client_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    bucket_id TEXT NOT NULL,
    reservation_id TEXT NOT NULL CHECK (reservation_id ~ '[^[:space:]]'),
    idempotency_key TEXT NOT NULL CHECK (idempotency_key ~ '[^[:space:]]'),
    status TEXT NOT NULL CHECK (status IN ('reserved', 'committed', 'released')),
    payload security.encrypted_payload NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (client_id, reservation_id),
    UNIQUE (client_id, grant_id, bucket_id, idempotency_key),
    FOREIGN KEY (client_id, grant_id, bucket_id)
        REFERENCES operations.limit_buckets (client_id, grant_id, bucket_id)
);

-- Разрешает только однократное завершение резерва без замены его условий или ключа.
CREATE FUNCTION operations.check_reservation_transition() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'reserved' THEN
            RAISE EXCEPTION 'Новый резерв требует статуса reserved' USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.status <> 'reserved' OR NEW.status NOT IN ('committed', 'released')
       OR (NEW.client_id, NEW.grant_id, NEW.bucket_id, NEW.reservation_id, NEW.idempotency_key, NEW.payload, NEW.created_at)
          IS DISTINCT FROM
          (OLD.client_id, OLD.grant_id, OLD.bucket_id, OLD.reservation_id, OLD.idempotency_key, OLD.payload, OLD.created_at)
    THEN
        RAISE EXCEPTION 'Недопустимое изменение резерва' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER reservation_transition BEFORE INSERT OR UPDATE ON operations.limit_reservations
    FOR EACH ROW EXECUTE FUNCTION operations.check_reservation_transition();

CREATE TABLE operations.decision_records (
    client_id TEXT NOT NULL CHECK (client_id ~ '[^[:space:]]'),
    decision_id TEXT NOT NULL CHECK (decision_id ~ '[^[:space:]]'),
    grant_id TEXT,
    payload security.encrypted_payload NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (client_id, decision_id),
    FOREIGN KEY (client_id, grant_id) REFERENCES operations.authority_grants (client_id, grant_id)
);

CREATE TABLE jobs.scheduled_tasks (
    client_id TEXT NOT NULL CHECK (client_id ~ '[^[:space:]]'),
    task_id TEXT NOT NULL CHECK (task_id ~ '[^[:space:]]'),
    dedup_key TEXT NOT NULL CHECK (dedup_key ~ '[^[:space:]]'),
    priority INTEGER NOT NULL DEFAULT 0,
    due_at TIMESTAMPTZ NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    lease_owner TEXT CHECK (lease_owner ~ '[^[:space:]]'),
    lease_until TIMESTAMPTZ,
    fence BIGINT NOT NULL DEFAULT 0 CHECK (fence >= 0),
    payload security.encrypted_payload NOT NULL,
    PRIMARY KEY (client_id, task_id),
    UNIQUE (client_id, dedup_key),
    CHECK ((status = 'running') = (lease_owner IS NOT NULL)),
    CHECK ((status = 'running') = (lease_until IS NOT NULL)),
    CHECK (status <> 'running' OR fence > 0)
);
CREATE INDEX scheduled_ready ON jobs.scheduled_tasks (priority DESC, due_at, client_id, task_id) WHERE status = 'queued';
CREATE INDEX scheduled_expiry ON jobs.scheduled_tasks (lease_until) WHERE status = 'running';

CREATE TABLE jobs.task_events (
    client_id TEXT NOT NULL,
    event_id TEXT NOT NULL CHECK (event_id ~ '[^[:space:]]'),
    task_id TEXT NOT NULL,
    fence BIGINT NOT NULL CHECK (fence >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    payload security.encrypted_payload NOT NULL,
    PRIMARY KEY (client_id, event_id),
    FOREIGN KEY (client_id, task_id) REFERENCES jobs.scheduled_tasks (client_id, task_id)
);
CREATE INDEX task_history ON jobs.task_events (client_id, task_id, created_at);

CREATE TABLE jobs.outbox (
    client_id TEXT NOT NULL,
    dedup_key TEXT NOT NULL CHECK (dedup_key ~ '[^[:space:]]'),
    event_id TEXT NOT NULL,
    available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at TIMESTAMPTZ,
    payload security.encrypted_payload NOT NULL,
    PRIMARY KEY (client_id, dedup_key),
    FOREIGN KEY (client_id, event_id) REFERENCES jobs.task_events (client_id, event_id)
);
CREATE INDEX outbox_pending ON jobs.outbox (available_at) WHERE delivered_at IS NULL;

-- В зашифрованном контейнере хранятся единицы потребления, точная стоимость и валюта.
CREATE TABLE analytics.usage_records (
    client_id TEXT NOT NULL CHECK (client_id ~ '[^[:space:]]'),
    usage_id TEXT NOT NULL CHECK (usage_id ~ '[^[:space:]]'),
    task_id TEXT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    payload security.encrypted_payload NOT NULL,
    PRIMARY KEY (client_id, usage_id),
    FOREIGN KEY (client_id, task_id) REFERENCES jobs.scheduled_tasks (client_id, task_id)
);
CREATE INDEX usage_period ON analytics.usage_records (client_id, recorded_at);
