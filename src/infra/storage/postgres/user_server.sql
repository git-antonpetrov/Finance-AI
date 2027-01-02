-- Подключает отдельную БД только при включённом пользовательском API.
SELECT 'CREATE DATABASE user_db' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname='user_db') \gexec
\connect user_db
BEGIN;
SET LOCAL search_path = pg_catalog;
SELECT pg_advisory_xact_lock(hashtextextended('user_service.schema_migrations', 0));
SET LOCAL password_encryption = 'scram-sha-256';
SET LOCAL log_statement = 'none';
SET LOCAL log_min_error_statement = 'panic';
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='user_app') THEN
        CREATE ROLE user_app;
        COMMENT ON ROLE user_app IS 'Finance AI user service v1';
    ELSIF shobj_description('user_app'::regrole, 'pg_authid') IS DISTINCT FROM 'Finance AI user service v1' THEN
        RAISE EXCEPTION 'Роль user_app уже используется';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_database WHERE datname=current_database() AND datdba=current_user::regrole)
       OR EXISTS (SELECT FROM pg_namespace WHERE nspname NOT LIKE 'pg_%'
                  AND nspname NOT IN ('information_schema', 'public')
                  AND (nspname <> 'user_service' OR nspowner <> current_user::regrole
                       OR to_regclass('user_service.schema_migrations') IS NULL))
       OR EXISTS (SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)
       OR EXISTS (SELECT FROM pg_auth_members WHERE 'user_app'::regrole IN (member, roleid))
       OR EXISTS (SELECT FROM pg_database WHERE datdba='user_app'::regrole) THEN
        RAISE EXCEPTION 'База user_db или роль user_app уже используется';
    END IF;
END
$$;
\getenv user_password USER_DB_PASSWORD
ALTER ROLE user_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
    PASSWORD :'user_password';
ALTER ROLE user_app IN DATABASE user_db SET search_path TO user_service;
REVOKE ALL ON DATABASE admin_db, runtime_db FROM user_app;
REVOKE ALL ON DATABASE user_db FROM PUBLIC, admin_app, vector_app, document_app, rag_api_app, runtime_app, user_app;
GRANT CONNECT ON DATABASE user_db TO user_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC, user_app;
SELECT to_regnamespace('user_service') IS NOT NULL AS existing_users \gset
CREATE SCHEMA IF NOT EXISTS user_service;
CREATE TABLE IF NOT EXISTS user_service.schema_migrations (version integer PRIMARY KEY);
LOCK TABLE user_service.schema_migrations IN EXCLUSIVE MODE;
\if :existing_users
DO $$
BEGIN
    IF ARRAY(SELECT version FROM user_service.schema_migrations ORDER BY version)
        NOT IN (ARRAY[1], ARRAY[1, 2], ARRAY[1, 2, 3], ARRAY[1, 2, 3, 4]) THEN
        RAISE EXCEPTION 'Несовместимая версия схемы user_db';
    END IF;
END
$$;
\endif
SELECT NOT EXISTS (SELECT FROM user_service.schema_migrations WHERE version = 1) AS apply_users \gset
\if :apply_users
CREATE TABLE user_service.profiles (
    subject uuid PRIMARY KEY,
    login_hash bytea NOT NULL UNIQUE CHECK (octet_length(login_hash) = 32),
    password_salt bytea NOT NULL CHECK (octet_length(password_salt) >= 16),
    password_hash bytea NOT NULL CHECK (octet_length(password_hash) >= 32),
    profile_ciphertext bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
-- До регистрации отпечаток одобрен оператором, но ещё не связан с владельцем.
CREATE TABLE user_service.devices (
    fingerprint bytea PRIMARY KEY CHECK (octet_length(fingerprint) = 32),
    subject uuid REFERENCES user_service.profiles,
    enrolled_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    UNIQUE (fingerprint, subject)
);
CREATE TABLE user_service.sessions (
    access_hash bytea PRIMARY KEY CHECK (octet_length(access_hash) = 32),
    refresh_hash bytea NOT NULL UNIQUE CHECK (octet_length(refresh_hash) = 32),
    subject uuid NOT NULL,
    fingerprint bytea NOT NULL,
    access_expires_at timestamptz NOT NULL,
    refresh_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    FOREIGN KEY (fingerprint, subject) REFERENCES user_service.devices (fingerprint, subject),
    CHECK (access_expires_at <= refresh_expires_at)
);
CREATE INDEX sessions_device ON user_service.sessions (fingerprint);
CREATE TABLE user_service.throttles (
    bucket_hash bytea PRIMARY KEY CHECK (octet_length(bucket_hash) = 32),
    attempts integer NOT NULL CHECK (attempts >= 0),
    expires_at timestamptz NOT NULL
);
CREATE INDEX throttle_expiry ON user_service.throttles (expires_at);
-- Хранит привязку поставщика и подключения единожды для всех владельцев.
CREATE TABLE user_service.connections (
    binding_hash bytea PRIMARY KEY CHECK (octet_length(binding_hash) = 32),
    subject uuid NOT NULL REFERENCES user_service.profiles,
    binding_ciphertext bytea NOT NULL,
    revoked_at timestamptz
);
CREATE TABLE user_service.owner_state (
    subject uuid NOT NULL REFERENCES user_service.profiles,
    kind text NOT NULL,
    key_hash bytea NOT NULL CHECK (octet_length(key_hash) = 32),
    version bigint NOT NULL CHECK (version > 0),
    payload_ciphertext bytea NOT NULL,
    PRIMARY KEY (subject, kind, key_hash)
);
CREATE TABLE user_service.outbox (
    request_id uuid PRIMARY KEY,
    subject uuid NOT NULL REFERENCES user_service.profiles,
    kind text NOT NULL,
    dedup_hash bytea NOT NULL CHECK (octet_length(dedup_hash) = 32),
    payload_ciphertext bytea NOT NULL,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    completed_at timestamptz,
    UNIQUE (subject, kind, dedup_hash)
);
CREATE INDEX outbox_pending ON user_service.outbox (next_attempt_at) WHERE completed_at IS NULL;
INSERT INTO user_service.schema_migrations (version) VALUES (1);
\endif
SELECT NOT EXISTS (SELECT FROM user_service.schema_migrations WHERE version = 2) AS apply_identity \gset
\if :apply_identity
ALTER TABLE user_service.profiles
    ADD COLUMN security_version bigint NOT NULL DEFAULT 1 CHECK (security_version > 0),
    ADD COLUMN login_ciphertext bytea,
    ADD COLUMN consent_version text,
    ADD COLUMN consent_at timestamptz,
    ADD CHECK ((consent_at IS NULL) = (consent_version IS NULL));
ALTER TABLE user_service.sessions
    ADD COLUMN security_version bigint NOT NULL DEFAULT 1 CHECK (security_version > 0);
CREATE INDEX sessions_owner ON user_service.sessions (subject) WHERE revoked_at IS NULL;

-- При продлении сохраняет логический идентификатор для обоих листов одного устройства.
ALTER TABLE user_service.devices
    ADD COLUMN device_id uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN not_after timestamptz,
    ADD COLUMN overlap_until timestamptz,
    ADD CHECK (overlap_until IS NULL OR not_after IS NULL OR overlap_until <= not_after);
CREATE INDEX devices_owner ON user_service.devices (subject, device_id);

CREATE TABLE user_service.verified_contacts (
    subject uuid NOT NULL REFERENCES user_service.profiles,
    channel text NOT NULL CHECK (channel IN ('email', 'sms')),
    contact_hash bytea NOT NULL UNIQUE CHECK (octet_length(contact_hash) = 32),
    contact_ciphertext bytea NOT NULL,
    verified_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (subject, channel)
);

-- До регистрации и для фиктивной попытки профиль может отсутствовать.
CREATE TABLE user_service.enrollments (
    attempt_id uuid PRIMARY KEY,
    purpose text NOT NULL CHECK (purpose IN ('register', 'add', 'recover', 'renew')),
    subject uuid REFERENCES user_service.profiles,
    security_version bigint CHECK (security_version > 0),
    login_hash bytea NOT NULL CHECK (octet_length(login_hash) = 32),
    contact_hash bytea CHECK (octet_length(contact_hash) = 32),
    csr_sha256 bytea NOT NULL CHECK (octet_length(csr_sha256) = 32),
    key_hash bytea NOT NULL CHECK (octet_length(key_hash) = 32),
    source_fingerprint bytea,
    is_decoy boolean NOT NULL DEFAULT false,
    state text NOT NULL CHECK (state IN ('contact', 'password', 'factor', 'replacement', 'setup',
        'backup_pending', 'ready', 'issuing', 'bound', 'cancelled', 'expired', 'conflict')),
    payload_ciphertext bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    resend_at timestamptz,
    UNIQUE (attempt_id, subject),
    UNIQUE (attempt_id, csr_sha256),
    FOREIGN KEY (source_fingerprint, subject) REFERENCES user_service.devices (fingerprint, subject),
    CHECK ((subject IS NULL) = (security_version IS NULL)),
    CHECK ((purpose IN ('register', 'recover')) = (contact_hash IS NOT NULL)),
    CHECK ((purpose = 'renew') = (source_fingerprint IS NOT NULL)),
    CHECK (purpose <> 'renew' OR subject IS NOT NULL),
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '15 minutes'),
    CHECK (state NOT IN ('issuing', 'bound') OR
           (NOT is_decoy AND (purpose = 'register' OR subject IS NOT NULL))),
    CHECK (state <> 'bound' OR subject IS NOT NULL)
);
CREATE INDEX enrollments_expiry ON user_service.enrollments (expires_at);
CREATE UNIQUE INDEX reserved_login ON user_service.enrollments (login_hash)
    WHERE purpose = 'register' AND state = 'issuing';
CREATE UNIQUE INDEX reserved_contact ON user_service.enrollments (contact_hash)
    WHERE purpose = 'register' AND state = 'issuing';
CREATE UNIQUE INDEX issued_key ON user_service.enrollments (key_hash) WHERE state IN ('issuing', 'bound');

CREATE TABLE user_service.issuance_admissions (
    attempt_id uuid PRIMARY KEY,
    csr_sha256 bytea NOT NULL,
    request_id uuid NOT NULL UNIQUE,
    mode text NOT NULL CHECK (mode IN ('first', 'add', 'replace', 'recover', 'renew')),
    replace_device_id uuid,
    payload_ciphertext bytea,
    admitted_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    FOREIGN KEY (attempt_id, csr_sha256) REFERENCES user_service.enrollments (attempt_id, csr_sha256),
    CHECK ((mode = 'replace') = (replace_device_id IS NOT NULL)),
    CHECK (expires_at > admitted_at)
);
CREATE TABLE user_service.issuance_receipts (
    attempt_id uuid PRIMARY KEY REFERENCES user_service.issuance_admissions,
    fingerprint bytea NOT NULL UNIQUE CHECK (octet_length(fingerprint) = 32),
    certificate bytea NOT NULL CHECK (octet_length(certificate) > 0),
    not_after timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now()
);

-- Связывает одноразовое доказательство с попыткой либо с листом и контекстом входа.
CREATE TABLE user_service.challenges (
    challenge_id uuid PRIMARY KEY,
    purpose text NOT NULL CHECK (purpose IN ('register', 'recover', 'add', 'session', 'reauth',
        'grant', 'contact', 'setup', 'backup')),
    action text,
    attempt_id uuid REFERENCES user_service.enrollments,
    subject uuid REFERENCES user_service.profiles,
    security_version bigint CHECK (security_version > 0),
    fingerprint bytea,
    access_hash bytea CHECK (octet_length(access_hash) = 32),
    contact_hash bytea CHECK (octet_length(contact_hash) = 32),
    verifier_hash bytea CHECK (octet_length(verifier_hash) = 32),
    payload_ciphertext bytea,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    cancelled_at timestamptz,
    UNIQUE (challenge_id, subject),
    FOREIGN KEY (fingerprint, subject) REFERENCES user_service.devices (fingerprint, subject),
    FOREIGN KEY (attempt_id, subject) REFERENCES user_service.enrollments (attempt_id, subject),
    CHECK ((attempt_id IS NOT NULL AND fingerprint IS NULL AND access_hash IS NULL
            AND purpose IN ('register', 'recover', 'add', 'setup', 'backup'))
        OR (attempt_id IS NULL AND subject IS NOT NULL AND security_version IS NOT NULL
            AND fingerprint IS NOT NULL AND purpose NOT IN ('register', 'recover', 'add')
            AND (purpose = 'session') = (access_hash IS NULL))),
    CHECK (purpose NOT IN ('reauth', 'grant') OR action IS NOT NULL),
    CHECK (purpose <> 'contact' OR contact_hash IS NOT NULL),
    CHECK (consumed_at IS NULL OR cancelled_at IS NULL),
    CHECK (expires_at > created_at AND expires_at <= created_at +
           CASE WHEN purpose = 'backup' THEN interval '10 minutes' ELSE interval '5 minutes' END)
);
CREATE INDEX challenges_expiry ON user_service.challenges (expires_at);
CREATE INDEX challenges_attempt ON user_service.challenges (attempt_id) WHERE attempt_id IS NOT NULL;
CREATE TABLE user_service.delivery_outbox (
    delivery_id uuid PRIMARY KEY,
    challenge_id uuid NOT NULL UNIQUE REFERENCES user_service.challenges,
    payload_ciphertext bytea,
    state text NOT NULL DEFAULT 'queued' CHECK (state IN
        ('queued', 'pending', 'unknown', 'accepted', 'rejected', 'expired', 'cancelled')),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    attempted_at timestamptz,
    CHECK (expires_at > created_at),
    CHECK (state <> 'queued' OR payload_ciphertext IS NOT NULL),
    CHECK (state IN ('queued', 'pending', 'unknown') OR payload_ciphertext IS NULL)
);
CREATE INDEX delivery_queued ON user_service.delivery_outbox (created_at) WHERE state = 'queued';

CREATE TABLE user_service.factors (
    factor_id uuid PRIMARY KEY,
    subject uuid NOT NULL REFERENCES user_service.profiles,
    setup_id uuid NOT NULL UNIQUE,
    method text NOT NULL CHECK (method IN ('totp', 'passkey')),
    credential_hash bytea CHECK (octet_length(credential_hash) = 32),
    payload_ciphertext bytea,
    last_step bigint CHECK (last_step >= 0),
    sign_count bigint CHECK (sign_count >= 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    activated_at timestamptz,
    revoked_at timestamptz,
    FOREIGN KEY (setup_id, subject) REFERENCES user_service.challenges (challenge_id, subject),
    CHECK ((method = 'passkey') = (credential_hash IS NOT NULL)),
    CHECK (revoked_at IS NOT NULL OR payload_ciphertext IS NOT NULL)
);
CREATE UNIQUE INDEX factor_credential ON user_service.factors (credential_hash) WHERE revoked_at IS NULL;
CREATE INDEX factors_owner ON user_service.factors (subject) WHERE revoked_at IS NULL;
CREATE TABLE user_service.backup_sets (
    set_id uuid PRIMARY KEY,
    subject uuid NOT NULL REFERENCES user_service.profiles,
    verify_number smallint NOT NULL CHECK (verify_number BETWEEN 1 AND 10),
    confirmed_at timestamptz,
    activated_at timestamptz,
    revoked_at timestamptz,
    UNIQUE (set_id, subject),
    FOREIGN KEY (set_id, subject) REFERENCES user_service.challenges (challenge_id, subject),
    CHECK (activated_at IS NULL OR confirmed_at IS NOT NULL)
);
CREATE UNIQUE INDEX active_backup_set ON user_service.backup_sets (subject)
    WHERE activated_at IS NOT NULL AND revoked_at IS NULL;
CREATE TABLE user_service.backup_codes (
    set_id uuid NOT NULL,
    subject uuid NOT NULL,
    number smallint NOT NULL CHECK (number BETWEEN 1 AND 10),
    verifier_hash bytea NOT NULL CHECK (octet_length(verifier_hash) = 32),
    consumed_at timestamptz,
    attempt_id uuid UNIQUE,
    PRIMARY KEY (set_id, number),
    FOREIGN KEY (set_id, subject) REFERENCES user_service.backup_sets (set_id, subject),
    FOREIGN KEY (attempt_id, subject) REFERENCES user_service.enrollments (attempt_id, subject),
    CHECK (attempt_id IS NULL OR consumed_at IS NOT NULL)
);

-- Сохраняет хеш контекста и запроса для сверки повторов без повторной выдачи секрета.
CREATE TABLE user_service.request_receipts (
    request_id uuid PRIMARY KEY,
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    secret_issued boolean NOT NULL DEFAULT false,
    response_ciphertext bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (NOT secret_issued OR response_ciphertext IS NULL)
);
-- Сохраняет выбор до отправки в ядро независимо от жизненного цикла сессии.
CREATE TABLE user_service.decision_submissions (
    subject uuid NOT NULL REFERENCES user_service.profiles,
    revision_hash bytea NOT NULL CHECK (octet_length(revision_hash) = 32),
    request_id uuid NOT NULL,
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    payload_ciphertext bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    task_id uuid,
    receipt_ciphertext bytea,
    reconciled_at timestamptz,
    PRIMARY KEY (subject, revision_hash),
    UNIQUE (subject, request_id),
    CHECK ((task_id IS NULL) = (receipt_ciphertext IS NULL))
);
INSERT INTO user_service.schema_migrations (version) VALUES (2);
\endif
SELECT NOT EXISTS (SELECT FROM user_service.schema_migrations WHERE version = 3) AS apply_banks \gset
\if :apply_banks
CREATE TABLE user_service.bank_connections (
    subject uuid REFERENCES user_service.profiles(subject) ON DELETE CASCADE,
    provider_id text CHECK (provider_id IN ('tbank_web', 'sber_web', 'alfa_web', 'vtb_web')),
    PRIMARY KEY (subject, provider_id)
);
CREATE TABLE user_service.bank_onboarding (
    subject uuid PRIMARY KEY REFERENCES user_service.profiles(subject) ON DELETE CASCADE
);
INSERT INTO user_service.schema_migrations (version) VALUES (3);
\else
DO $$
BEGIN
    IF EXISTS (
        SELECT FROM (VALUES
            ('user_service.bank_connections'::regclass, ARRAY['subject uuid', 'provider_id text']),
            ('user_service.bank_onboarding'::regclass, ARRAY['subject uuid'])
        ) AS expected(relation, columns)
        WHERE ARRAY(
            SELECT attname || ' ' || format_type(atttypid, atttypmod)
            FROM pg_attribute WHERE attrelid = relation AND attnum > 0 AND NOT attisdropped ORDER BY attnum
        ) <> columns
        OR NOT EXISTS (
            SELECT FROM pg_constraint WHERE conrelid = relation AND contype = 'p'
                AND cardinality(conkey) = cardinality(columns)
        )
        OR NOT EXISTS (
            SELECT FROM pg_constraint WHERE conrelid = relation AND contype = 'f'
                AND confrelid = 'user_service.profiles'::regclass AND confdeltype = 'c'
        )
    ) THEN
        RAISE EXCEPTION 'Несовместимая структура банковских таблиц user_db';
    END IF;
END
$$;
\endif
SELECT NOT EXISTS (SELECT FROM user_service.schema_migrations WHERE version = 4) AS apply_providers \gset
\if :apply_providers
CREATE TABLE user_service.provider_links (
    subject uuid REFERENCES user_service.profiles(subject) ON DELETE CASCADE,
    provider_id text CHECK (provider_id IN ('tbank_web', 'sber_web', 'alfa_web', 'vtb_web', 'tinvest_mcp')),
    connection_id uuid UNIQUE NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    state text NOT NULL,
    expires_at timestamptz,
    applied_revision bigint,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (subject, provider_id)
);
-- Сохраняет задания очистки после удаления владельца.
CREATE TABLE user_service.provider_jobs (
    job_id uuid PRIMARY KEY,
    subject uuid NOT NULL,
    provider_id text NOT NULL,
    connection_id uuid NOT NULL,
    generation bigint NOT NULL,
    kind text NOT NULL,
    attempts int NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz,
    UNIQUE (connection_id, generation, kind)
);
CREATE INDEX provider_jobs_due ON user_service.provider_jobs (next_attempt_at) WHERE completed_at IS NULL;
CREATE TABLE user_service.provider_publication_epochs (
    kind text PRIMARY KEY CHECK (kind IN ('browser', 'mcp')),
    epoch bigint NOT NULL DEFAULT 0,
    applied_epoch bigint NOT NULL DEFAULT 0,
    applied_revision bigint,
    applied_digest text,
    expires_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO user_service.provider_publication_epochs (kind) VALUES ('browser'), ('mcp');
INSERT INTO user_service.provider_links (subject, provider_id, connection_id, generation, state)
SELECT subject, provider_id, gen_random_uuid(), 1, 'saved' FROM user_service.bank_connections;
\endif

REVOKE ALL ON SCHEMA user_service FROM PUBLIC, admin_app, vector_app, document_app, rag_api_app, runtime_app, user_app;
SELECT format('REVOKE ALL ON %s FROM PUBLIC, admin_app, vector_app, document_app, rag_api_app, runtime_app, user_app',
              oid::regclass)
FROM pg_class WHERE relnamespace='user_service'::regnamespace AND relkind IN ('r','p','v','m','f')
    AND relname NOT IN ('provider_links','provider_jobs','provider_publication_epochs') \gexec
GRANT USAGE ON SCHEMA user_service TO user_app;
GRANT SELECT, INSERT, DELETE ON user_service.bank_connections TO user_app;
GRANT SELECT, INSERT ON user_service.bank_onboarding TO user_app;
GRANT SELECT ON user_service.schema_migrations TO user_app;
GRANT SELECT, INSERT, UPDATE ON user_service.connections, user_service.owner_state, user_service.outbox TO user_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON user_service.throttles TO user_app;
GRANT SELECT, INSERT ON user_service.profiles, user_service.devices, user_service.sessions TO user_app;
GRANT UPDATE (password_salt, password_hash, profile_ciphertext, security_version, login_ciphertext,
    consent_version, consent_at) ON user_service.profiles TO user_app;
GRANT UPDATE (subject, revoked_at, not_after, overlap_until) ON user_service.devices TO user_app;
GRANT UPDATE (revoked_at, security_version) ON user_service.sessions TO user_app;
GRANT SELECT, INSERT ON user_service.verified_contacts, user_service.enrollments,
    user_service.issuance_admissions, user_service.issuance_receipts, user_service.challenges,
    user_service.delivery_outbox, user_service.factors, user_service.backup_sets,
    user_service.backup_codes, user_service.request_receipts, user_service.decision_submissions TO user_app;
GRANT UPDATE (contact_hash, contact_ciphertext, verified_at) ON user_service.verified_contacts TO user_app;
GRANT UPDATE (subject, security_version, state, payload_ciphertext, resend_at) ON user_service.enrollments TO user_app;
GRANT UPDATE (consumed_at, payload_ciphertext) ON user_service.issuance_admissions TO user_app;
GRANT UPDATE (attempts, consumed_at, cancelled_at, payload_ciphertext) ON user_service.challenges TO user_app;
GRANT UPDATE (state, attempted_at, payload_ciphertext) ON user_service.delivery_outbox TO user_app;
GRANT UPDATE (last_step, sign_count, activated_at, revoked_at, payload_ciphertext) ON user_service.factors TO user_app;
GRANT UPDATE (confirmed_at, activated_at, revoked_at) ON user_service.backup_sets TO user_app;
GRANT UPDATE (consumed_at, attempt_id) ON user_service.backup_codes TO user_app;
GRANT UPDATE (secret_issued, response_ciphertext) ON user_service.request_receipts TO user_app;
GRANT UPDATE (task_id, receipt_ciphertext, reconciled_at) ON user_service.decision_submissions TO user_app;
\if :apply_providers
GRANT SELECT, INSERT ON user_service.provider_links, user_service.provider_jobs,
    user_service.provider_publication_epochs TO user_app;
GRANT UPDATE (connection_id, generation, state, expires_at, applied_revision, updated_at)
    ON user_service.provider_links TO user_app;
GRANT UPDATE (attempts, next_attempt_at, completed_at) ON user_service.provider_jobs TO user_app;
GRANT UPDATE (epoch, applied_epoch, applied_revision, applied_digest, expires_at, updated_at)
    ON user_service.provider_publication_epochs TO user_app;
\endif
DO $$
DECLARE
    spec record;
BEGIN
    FOR spec IN SELECT * FROM (VALUES
        ('user_service.provider_links'::regclass,
         ARRAY['subject uuid!', 'provider_id text!', 'connection_id uuid!', 'generation bigint!', 'state text!',
               'expires_at timestamp with time zone', 'applied_revision bigint', 'updated_at timestamp with time zone!=now()'],
         ARRAY['PRIMARY KEY (subject, provider_id)', 'UNIQUE (connection_id)',
               'FOREIGN KEY (subject) REFERENCES user_service.profiles(subject) ON DELETE CASCADE',
               'CHECK ((generation > 0))',
               $check$CHECK ((provider_id = ANY (ARRAY['tbank_web'::text, 'sber_web'::text, 'alfa_web'::text, 'vtb_web'::text, 'tinvest_mcp'::text])))$check$],
         ARRAY['connection_id','generation','state','expires_at','applied_revision','updated_at']),
        ('user_service.provider_jobs'::regclass,
         ARRAY['job_id uuid!', 'subject uuid!', 'provider_id text!', 'connection_id uuid!', 'generation bigint!',
               'kind text!', 'attempts integer!=0', 'next_attempt_at timestamp with time zone!=now()',
               'completed_at timestamp with time zone'],
         ARRAY['PRIMARY KEY (job_id)', 'UNIQUE (connection_id, generation, kind)'],
         ARRAY['attempts','next_attempt_at','completed_at']),
        ('user_service.provider_publication_epochs'::regclass,
         ARRAY['kind text!', 'epoch bigint!=0', 'applied_epoch bigint!=0', 'applied_revision bigint',
               'applied_digest text', 'expires_at timestamp with time zone', 'updated_at timestamp with time zone!=now()'],
         ARRAY['PRIMARY KEY (kind)', $check$CHECK ((kind = ANY (ARRAY['browser'::text, 'mcp'::text])))$check$],
         ARRAY['epoch','applied_epoch','applied_revision','applied_digest','expires_at','updated_at'])
    ) AS expected(relation, columns, constraints, writable)
    LOOP
        IF ARRAY(
            SELECT attname || ' ' || format_type(atttypid, atttypmod) || CASE WHEN attnotnull THEN '!' ELSE '' END
                   || coalesce('=' || pg_get_expr(adbin, adrelid), '')
            FROM pg_attribute LEFT JOIN pg_attrdef ON adrelid=attrelid AND adnum=attnum
            WHERE attrelid=spec.relation AND attnum > 0 AND NOT attisdropped ORDER BY attnum
        ) <> spec.columns OR ARRAY(
            SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid=spec.relation ORDER BY 1
        ) <> ARRAY(SELECT unnest(spec.constraints) ORDER BY 1)
        OR EXISTS (SELECT FROM pg_index WHERE indrelid=spec.relation AND NOT (indisvalid AND indisready))
        OR NOT has_table_privilege('user_app', spec.relation, 'SELECT')
        OR NOT has_table_privilege('user_app', spec.relation, 'INSERT')
        OR has_table_privilege('user_app', spec.relation, 'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
        OR has_any_column_privilege('user_app', spec.relation, 'REFERENCES')
        OR EXISTS (
            SELECT FROM pg_attribute WHERE attrelid=spec.relation AND attnum > 0 AND NOT attisdropped
              AND has_column_privilege('user_app', spec.relation, attnum, 'UPDATE') <> (attname = ANY(spec.writable))
        ) THEN
            RAISE EXCEPTION 'Несовместимая структура или права %', spec.relation;
        END IF;
    END LOOP;
    IF NOT EXISTS (
        SELECT FROM pg_index WHERE indexrelid='user_service.provider_jobs_due'::regclass
            AND indrelid='user_service.provider_jobs'::regclass AND NOT indisunique AND indnatts=1
            AND pg_get_indexdef(indexrelid, 1, false)='next_attempt_at'
            AND pg_get_expr(indpred, indrelid)='(completed_at IS NULL)'
    ) OR (SELECT count(*) FROM user_service.provider_publication_epochs) <> 2 THEN
        RAISE EXCEPTION 'Несовместимый индекс заданий или набор эпох публикации';
    END IF;
END
$$;
\if :apply_providers
INSERT INTO user_service.schema_migrations (version) VALUES (4);
\endif
COMMIT;
