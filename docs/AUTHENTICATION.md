# Vorqara Code authentication foundation

## Current implementation

The API provides a provider-neutral, passwordless email verification flow:

- `POST /api/auth/request-code` accepts an email address and creates a ten-minute, one-time challenge.
- `POST /api/auth/verify` accepts the challenge ID, email address and eight-digit code. A successful verification creates or activates the global identity, ensures it owns a personal workspace, and issues an opaque refresh session.
- `GET /api/auth/session` resolves the HttpOnly session cookie.
- `GET /api/auth/workspaces` returns only the active personal, team and client workspaces linked to that verified session.
- `POST /api/auth/refresh` rotates the opaque refresh token.
- `POST /api/auth/logout` revokes the current session.

New and existing addresses use the same request path to avoid account enumeration. The database enforces a maximum of three challenges per email in fifteen minutes and ten per twenty-four hours. Each challenge permits at most five verification attempts. A successful challenge can be consumed only once.

The API stores an HMAC-SHA256 digest of the email code and a SHA-256 digest of the opaque refresh token. Raw verification codes and refresh tokens are never stored in PostgreSQL. The refresh token is delivered only as a Secure (in production), HttpOnly, SameSite=Lax cookie scoped to `/api/auth`. Refresh-token reuse revokes all sessions for the affected identity.

## Browser integration

The web app now contains the passwordless email-code flow and an authenticated workspace overview. It sends credentialed requests to the API and relies on the host-only HttpOnly session cookie; it does not read or store refresh tokens in browser JavaScript.

Configure `NEXT_PUBLIC_API_BASE_URL` to the API origin (local example: `http://localhost:4000`; planned production origin: `https://api.code.vorqara.com`). Configure the API's `API_ALLOWED_ORIGINS` with the exact web origin (local example: `http://localhost:3000`; planned production origin: `https://code.vorqara.com`). These production hostnames are deployment targets, not claims that DNS or infrastructure is already provisioned.

The current workspace page is an account/workspace overview only. It does not yet select a server-side active workspace or expose repository, scan, finding or policy workflows.

## Transactional email delivery (Resend)

The API uses the provider-neutral `AuthEmailSender` interface. The initial production adapter is `ResendAuthEmailSender`, which calls the Resend HTTPS API directly (no provider SDK dependency).

Required server-side environment variables:

- `RESEND_API_KEY`: restricted Resend sending key for the verified `notify.code.vorqara.com` domain.
- `RESEND_FROM_EMAIL`: verified sender, initially `Vorqara Code <auth@notify.code.vorqara.com>`.

Resend domain settings agreed for the initial setup: sending enabled, receiving disabled, open tracking disabled and click tracking disabled. The sending domain is isolated from the root company mail domain.

The adapter uses HTTPS, an eight-second request timeout, a plain-text and HTML message, and generic client-facing failures. It never logs verification codes, exposes provider response bodies, or returns provider credentials to clients. If delivery fails, the auth service invalidates the newly issued challenge. The provider can be replaced without changing the authentication service.

Do not replace this adapter with console logging, return codes in API responses, or put codes in query strings. Store provider credentials only in the deployment secret manager. Keep `RESEND_API_KEY` server-side; never prefix it with `NEXT_PUBLIC_`.

Email delivery still requires a restricted API key, production runtime secret configuration and an end-to-end test to a real inbox before OTP authentication can be considered operational.

## Required runtime configuration

- `DATABASE_URL`: connection string for a dedicated LOGIN role that is a member of the NOLOGIN `vorqara_app` privilege role (the CI example is `vorqara_test_login`). Do not connect as the migration owner or a superuser. Provision a unique production login credential out-of-band.
- `AUTH_CHALLENGE_SECRET`: independent cryptographically random secret of at least 32 bytes. Generate with `openssl rand -base64 48`.
- `API_ALLOWED_ORIGINS`: exact browser origins permitted to use credentialed API requests. Production startup already fails if this is missing.
- `NODE_ENV=production`: enables Secure cookies.

Never reuse the token-encryption key as the challenge HMAC secret. Never commit real secrets.

## Database privilege boundary

The migrations create `vorqara_auth_executor` as a NOLOGIN BYPASSRLS role. It owns only the narrowly scoped authentication SECURITY DEFINER routines, has USAGE (not CREATE) on the application schema, and has the table privileges needed to create verified identities, provision personal workspaces and manage sessions. The API runtime role is not a member of this role and receives EXECUTE only on named functions. The migration principal must be authorized to create this role and transfer function ownership.

The API runtime role must not own application tables, be a superuser, or have BYPASSRLS. Do not grant it membership in `vorqara_auth_executor`.

## Not yet complete / release blockers

- Transactional email provider selection and verified sender/domain configuration.
- End-to-end HTTP tests against PostgreSQL, including full cookie lifecycle and provider delivery; current unit tests cover service logic and controller cookie/origin behaviour.
- MFA and account recovery.
- Trusted proxy configuration and IP/device-level abuse controls at the edge.
- Session revocation management UI and identity/workspace selection.
- Staging deployment and independent security review.

This is an authentication foundation, not a production-ready identity system. Do not enable public signup until provider delivery, HTTP integration tests, rate limiting at the edge, MFA policy and staging acceptance are complete.
