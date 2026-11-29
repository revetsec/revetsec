CREATE TABLE oidc_logout_scope (
    scope_key bytea PRIMARY KEY CHECK (octet_length(scope_key) = 32),
    generation bigint NOT NULL DEFAULT 0 CHECK (generation >= 0)
);

CREATE TABLE oidc_app_session (
    local_session_id uuid PRIMARY KEY,
    scope_key bytea NOT NULL REFERENCES oidc_logout_scope,
    subject_id bytea NOT NULL,
    provider_session_id bytea
);
CREATE INDEX oidc_session_scope ON oidc_app_session (scope_key);
CREATE INDEX oidc_logout_subject ON oidc_app_session USING hash (subject_id);
CREATE INDEX oidc_logout_session ON oidc_app_session USING hash (provider_session_id);

CREATE TABLE oidc_logout_delivery (
    scope_key bytea NOT NULL REFERENCES oidc_logout_scope,
    token_id_hash bytea NOT NULL CHECK (octet_length(token_id_hash) = 32),
    generation bigint NOT NULL CHECK (generation > 0),
    subject_id bytea,
    provider_session_id bytea,
    received_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (scope_key, token_id_hash),
    UNIQUE (scope_key, generation),
    CHECK (subject_id IS NOT NULL OR provider_session_id IS NOT NULL)
);
