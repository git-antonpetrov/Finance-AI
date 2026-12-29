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

-- Защищает исходный день и привязку запроса при смене исполнителя.
CREATE FUNCTION analytics.check_consultation_transition() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'reserved' THEN
            RAISE EXCEPTION 'Invalid initial consultation status' USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.status <> 'reserved'
       OR (NEW.client_id, NEW.request_id, NEW.fingerprint, NEW.task_id, NEW.quota_day)
          IS DISTINCT FROM (OLD.client_id, OLD.request_id, OLD.fingerprint, OLD.task_id, OLD.quota_day)
       OR NOT ((NEW.status = 'reserved' AND NEW.fence > OLD.fence)
           OR (NEW.status IN ('consumed', 'released') AND NEW.fence = OLD.fence))
    THEN
        RAISE EXCEPTION 'Invalid consultation transition' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER consultation_transition BEFORE INSERT OR UPDATE ON analytics.consultation_reservations
    FOR EACH ROW EXECUTE FUNCTION analytics.check_consultation_transition();

-- Запрещает уменьшать число уже выданных ответов в исходных сутках.
CREATE FUNCTION analytics.check_consultation_counter() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.consumed < OLD.consumed OR (NEW.client_id, NEW.quota_day) IS DISTINCT FROM (OLD.client_id, OLD.quota_day)
    THEN
        RAISE EXCEPTION 'Invalid consultation counter' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER consultation_counter BEFORE UPDATE ON analytics.consultation_counters
    FOR EACH ROW EXECUTE FUNCTION analytics.check_consultation_counter();
