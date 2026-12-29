-- Подключает отдельную БД только при включённом пользовательском API.
SELECT 'CREATE DATABASE user_db' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname='user_db') \gexec
\connect user_db
BEGIN;
SET LOCAL search_path = pg_catalog;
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
CREATE SCHEMA IF NOT EXISTS user_service;
CREATE TABLE IF NOT EXISTS user_service.schema_migrations (version integer PRIMARY KEY);
DO $$
BEGIN
    IF EXISTS (SELECT FROM user_service.schema_migrations WHERE version <> 1) THEN
        RAISE EXCEPTION 'Несовместимая версия схемы user_db';
    END IF;
END
$$;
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
REVOKE ALL ON SCHEMA user_service FROM PUBLIC, admin_app, vector_app, document_app, rag_api_app, runtime_app, user_app;
REVOKE ALL ON ALL TABLES IN SCHEMA user_service
    FROM PUBLIC, admin_app, vector_app, document_app, rag_api_app, runtime_app, user_app;
GRANT USAGE ON SCHEMA user_service TO user_app;
GRANT SELECT ON user_service.schema_migrations TO user_app;
GRANT SELECT, INSERT, UPDATE ON user_service.profiles, user_service.devices, user_service.connections,
    user_service.owner_state, user_service.outbox TO user_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON user_service.sessions, user_service.throttles TO user_app;
COMMIT;
