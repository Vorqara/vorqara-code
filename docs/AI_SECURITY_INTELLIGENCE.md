# AI Security Intelligence

AI analysis is an advisory layer over real scanner findings. Core scanning, triage,
and reporting remain available when no AI provider is configured or a provider fails.

## Configure a provider

Set these values in the API runtime's secret manager (never commit credentials):

- `AI_API_BASE_URL`: OpenAI-compatible API base URL (defaults to `https://api.openai.com/v1`).
- `AI_API_KEY`: provider credential.
- `AI_MODEL`: provider model identifier.

The provider is called server-side. The browser never receives the key. Do not place
provider credentials in source control, support tickets, or chat.

## API

`POST /api/ai/findings/:findingId/analyze`

Requires the normal HttpOnly session and active-workspace context. The finding is
loaded from the active tenant; clients cannot submit arbitrary finding metadata.
Optional JSON body: `{"sourceContext":"..."}`. Source context is optional, capped
at 12,000 characters, redacted for common credential formats, hashed for audit,
and treated as untrusted input. No repository checkout or whole-repository upload
is performed by this endpoint.

The structured response includes summary, scanner evidence, attack scenario,
business impact, remediation, confidence, and assumptions. All analysis is marked
advisory. AI cannot change finding severity/state, close findings, modify branches,
or create pull requests.

## Security controls and current limits

- Tenant membership is rechecked in the database transaction for reads and writes.
- Analysis records are tenant-owned, RLS-protected, and linked to the finding, scan,
  actor, provider/model, and SHA-256 hash of redacted optional context.
- Provider requests have a 20-second timeout; input and streamed output are bounded.
- Each identity is limited to five AI analyses per active workspace per minute using an atomic database counter.
- Response fields are schema-validated before persistence.
- Source text is explicitly marked untrusted to mitigate prompt injection.
- Common private-key, GitHub, API, and AWS access-key patterns are redacted.
- Provider errors are not returned to clients; no provider payload is logged.
- AI is fail-closed when unconfigured or unavailable. Existing scanner results are
  never altered by an AI failure.

Before beta release, extend redaction with the organisation's secret patterns,
add provider-specific privacy controls and budgets, and perform adversarial
prompt-injection, data-leakage, rate-limit, and retention testing. AI Patch
Assistant is a separate workflow and must not be enabled until isolated patch
validation and explicit human approval are implemented.
