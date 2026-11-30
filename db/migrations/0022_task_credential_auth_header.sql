-- diff_authz_response replays a request under two identities to detect cross-tenant
-- access (IDOR/BOLA). A test account needs the auth material to substitute into the
-- replayed request (a Cookie / Authorization value), which username+password alone
-- do not provide. auth_header carries that material, sealed at rest like password
-- (secrets.go, AES-256-GCM, AAD task_credentials.auth_header). Empty = no stored
-- session: the identity cannot be replayed until save_task_credential records one.
ALTER TABLE task_credentials ADD COLUMN IF NOT EXISTS auth_header TEXT NOT NULL DEFAULT '';
