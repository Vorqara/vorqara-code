# GitLab integration

Vorqara Code uses a server-side OAuth authorization-code flow with PKCE. The initial integration requests `read_api read_user read_repository` so it can verify the authorizing account, enumerate projects visible to that user, and later allow read-only repository checkout. It does not request GitLab's broad `api` scope.

## GitLab OAuth application

Create an OAuth application in GitLab user settings and register this callback:

`https://<API_HOST>/api/integrations/gitlab/callback`

Enable the `read_api`, `read_user`, and `read_repository` scopes. Configure the following in the API runtime secret manager:

- `GITLAB_BASE_URL=https://gitlab.com` (or a trusted self-managed HTTPS origin)
- `GITLAB_CLIENT_ID`
- `GITLAB_CLIENT_SECRET`
- `GITLAB_OAUTH_CALLBACK_URL`
- `GITLAB_STATE_SECRET_BASE64` (independent random secret, at least 32 bytes)
- `GITLAB_TOKEN_ENCRYPTION_KEY_BASE64` (independent random 32-byte AES key)

Never commit these values or send them through chat. Rotate the encryption key only with a planned re-encryption migration; existing token ciphertext cannot be decrypted with a replacement key.

## Implemented behavior

- Owner/admin-only connect and refresh operations.
- Workspace-bound signed OAuth state, one-time database nonce and PKCE S256.
- HttpOnly, short-lived verifier cookie; OAuth tokens never reach the browser.
- AES-256-GCM encryption of access and refresh tokens at rest.
- Refresh-token rotation; expired/revoked credentials require reauthorization.
- Membership-scoped project listing and bounded pagination (up to 20 pages of 100).
- Repository/project metadata validation before import.
- Projects are marked disconnected only after a complete inventory; incomplete pagination never disconnects unseen projects.

The current dashboard lists GitLab project inventory. The workspace scan API now accepts a GitLab project inventory ID (`POST /api/scans` with `gitlabProjectId`) and routes the job through the shared provider-neutral queue. The API resolves/refreshes the tenant-scoped OAuth access token only after a worker claims that project's job; the worker validates the clone origin against `SCANNER_GITLAB_BASE_URL` and checks out with Git askpass. UI scan controls, GitLab webhook-triggered scans, staging verification and external-tester acceptance remain outstanding. The connection currently targets one GitLab user identity per workspace; multi-account and multiple self-managed instances per workspace need a later connection selector.
