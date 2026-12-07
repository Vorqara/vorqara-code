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
- Webhook: leave disabled until the signed webhook endpoint is implemented.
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
3. GitHub redirects to the configured Setup URL with its installation details.
4. The API verifies the signed, expiring state against the authenticated identity
   and active workspace, validates the installation through the GitHub App API,
   and mints a short-lived installation access token.
5. The API imports repository metadata into the active workspace using the
   membership-validated database transaction.
6. The temporary installation token is discarded. It is not stored in the
   database.

## 5. Before enabling beta customers

The current code provides the initial installation and repository inventory
vertical slice. The following remain required before public beta:

- Add and test signed GitHub webhooks for installation changes, repository
  additions/removals, suspension, and uninstall.
- Complete independent security review of callback ownership binding, replay
  handling, installation-to-workspace association, and account switching.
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

Repository additions are not silently imported by a webhook; an owner/admin
must refresh the repository inventory through the authenticated integration
flow. Webhook sender information is retained for audit, but it is not yet a
cryptographic link between a GitHub user and a Vorqara identity. Complete that
account-linking/installation-actor review before external beta.
