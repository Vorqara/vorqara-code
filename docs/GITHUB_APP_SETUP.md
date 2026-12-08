# GitHub App setup for Vorqara Code

This guide configures the GitHub App used for repository onboarding. Do not publish
or enable customer onboarding until the integration callback and webhook lifecycle
have completed the security review and staging acceptance tests.

## 1. Create the GitHub App

Create a GitHub App owned by the Vorqara Technologies GitHub organisation.

Suggested identity:
- Name: Vorqara Code
- Homepage URL: `https://vorqara.com`
- Setup URL: `https://<API_HOST>/api/integrations/github/callback`
- Callback URL: `https://<API_HOST>/api/integrations/github/oauth/callback`
- Under **Identifying and authorizing users**, leave **Request user authorization (OAuth) during installation** disabled. Vorqara starts a separate OAuth web flow after the installation redirect so it can bind the authenticated Vorqara session to the verified GitHub actor.
- Webhook: `https://<API_HOST>/api/integrations/github/webhook` (configure the secret and events described below).
- Where can this GitHub App be installed? Any account (for a SaaS integration).

Repository permissions:
- Metadata: Read-only (required by GitHub).
- Contents: Read-only (required to clone selected repository snapshots for security scanning).
- No write permissions.
- Do not request Actions, Administration, Pull requests, or Checks permissions
  until a feature explicitly needs them and the permission review is approved.

The onboarding flow reads repositories selected by the installer and their
metadata. The scanner worker uses short-lived installation tokens with the
read-only Contents permission to clone the selected ref. Vorqara Code does not
write to repositories, create pull requests, or modify source code.

## 2. Configure the API environment

Set these variables only in the API deployment environment. Never add them to
Next.js `NEXT_PUBLIC_*` variables or commit them to Git.

- `GITHUB_APP_ID`: numeric App ID from the GitHub App settings.
- `GITHUB_APP_SLUG`: URL slug from the GitHub App URL.
- `GITHUB_APP_CLIENT_ID`: GitHub App OAuth client ID (not the numeric App ID).
- `GITHUB_APP_CLIENT_SECRET`: GitHub App OAuth client secret.
- `GITHUB_APP_OAUTH_CALLBACK_URL`: exact HTTPS callback URL registered in the GitHub App settings, ending in `/api/integrations/github/oauth/callback`.
- `GITHUB_APP_PRIVATE_KEY_BASE64`: base64-encoded contents of the App's PEM
  private key.
- `GITHUB_APP_STATE_SECRET`: base64-encoded random secret of at least 32 bytes.

Generate a state-signing secret with:

```bash
openssl rand -base64 48
```

Base64-encode the private key locally. Do not paste the PEM or the encoded value
into chat, tickets, source files, or screenshots.

## 3. Configure the frontend origin

Set `API_ALLOWED_ORIGINS` to the exact browser origin of the deployed web app,
for example `https://app.example.com`. If several frontends are allowed, use a
comma-separated list. The callback redirects to the first configured origin.

The frontend and API should be deployed on the same site (for example
`app.example.com` and `api.example.com`) so the HttpOnly session cookie can
be sent with credentialed API requests. Configure CORS for the exact frontend
origin only.

## 4. Installation flow

1. A signed-in workspace owner or admin requests an installation URL.
2. The user selects the GitHub account and repositories in GitHub's installation
   interface.
3. GitHub redirects to the Setup URL with the installation ID, action and signed state. The API treats the installation ID as untrusted input and does not connect it yet.
4. The API starts a separate GitHub OAuth authorization flow with a fresh signed state and PKCE S256 challenge. The PKCE verifier is held only in a short-lived HttpOnly cookie.
5. The OAuth callback exchanges the one-time code using the server-side client secret and PKCE verifier, calls GitHub `/user` to identify the actor, then calls `/user/installations` with that user access token. The installation is accepted only if GitHub confirms the authenticated actor has access to the exact installation ID.
6. Only after that actor-to-installation check does the API consume the original one-time setup nonce, validate the installation through the GitHub App API, mint a short-lived installation token and import repository metadata in a membership-validated transaction.
7. User and installation tokens are never stored or exposed to the browser. The OAuth user token is used only for the ownership/access check; the installation token is used for repository inventory and then discarded.

## 5. Before enabling beta customers

The current code provides the initial installation and repository inventory
vertical slice. The following remain required before public beta:

- Complete live staging acceptance of signed webhook verification, delivery replay protection, installation suspension/deletion, repository removal and queued/running job cancellation.
- Complete independent security review and live staging acceptance of the PKCE OAuth actor-to-installation binding, replay handling, installation-to-workspace association, and account switching.
- Add an explicit repository disconnect/reconnect workflow.
- Add rate limits, pagination/large-installation UX, and integration health
  monitoring.
- Complete controlled fixture-repository end-to-end scan acceptance and verify the worker deployment sandbox.
- Test against a GitHub App installed on a dedicated test organisation before
  connecting any customer repositories.

Installation tokens are short-lived credentials. Never log, persist, or expose
them to the browser.


## Signed lifecycle webhooks

Configure the GitHub App webhook URL as `https://YOUR_API_HOST/api/integrations/github/webhook`
and set a separate random webhook secret in `GITHUB_WEBHOOK_SECRET` (at least
32 bytes). Subscribe to **Installation** and **Installation repositories** events.
The API verifies `X-Hub-Signature-256` against the exact raw request body using
constant-time comparison, records delivery IDs and payload hashes for replay
protection/audit, and marks installations or repositories disconnected when
GitHub reports suspension, deletion or repository removal. Repeated delivery
IDs are idempotent.

Repository additions are not silently imported by a webhook; a workspace
owner/admin can refresh the repository inventory through the authenticated
`POST /api/integrations/github/repositories/refresh` endpoint. The refresh uses
a workspace-scoped SECURITY DEFINER resolver rather than granting direct
cross-tenant installation-table SELECT access. Signed webhook sender information
remains audit metadata; installation ownership is independently verified during
the OAuth callback using the authenticated GitHub user's accessible-installations
API. Complete live staging tests and independent review before external beta.
