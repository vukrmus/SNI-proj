CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE users (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username                TEXT NOT NULL UNIQUE,
    email                   TEXT UNIQUE,
    role                    TEXT NOT NULL DEFAULT 'developer'
                            CHECK (role IN ('admin', 'team_lead', 'developer')),
    auth_verifier           TEXT,
    master_salt             TEXT,
    auth_salt               TEXT,
    public_key              TEXT,
    encrypted_private_key   TEXT,
    totp_secret             TEXT,
    totp_enabled            BOOLEAN NOT NULL DEFAULT FALSE,
    oidc_sub                TEXT UNIQUE,
    is_frozen               BOOLEAN NOT NULL DEFAULT FALSE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_users_role ON users(role);

CREATE TABLE secrets (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id            UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    encrypted_blob      TEXT NOT NULL,
    key_version         INT NOT NULL DEFAULT 1,
    rotation_due_at     TIMESTAMPTZ,
    is_honeypot         BOOLEAN NOT NULL DEFAULT FALSE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_secrets_owner ON secrets(owner_id);

CREATE TABLE secret_shares (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    secret_id       UUID NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    encrypted_blob  TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (secret_id, user_id)
);

CREATE TABLE sessions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    refresh_token_hash  TEXT NOT NULL,
    rotated_from        UUID REFERENCES sessions(id),
    expires_at          TIMESTAMPTZ NOT NULL,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_sessions_user ON sessions(user_id);

CREATE TABLE policies (
    key         TEXT PRIMARY KEY,
    value       JSONB NOT NULL,
    updated_by  UUID REFERENCES users(id),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    action      TEXT NOT NULL,
    user_id     UUID,
    ip          TEXT,
    details     JSONB,
    prev_hash   TEXT NOT NULL,
    hash        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO policies (key, value) VALUES
    ('min_password_length',      '{"value": 8}'),
    ('rotation_days',            '{"value": 90}'),
    ('session_duration_min',     '{"value": 60}'),
    ('access_token_ttl_sec',     '{"value": 900}'),
    ('mfa_required',             '{"value": false}'),
    ('honeypot_endpoint_enabled','{"value": false}');
