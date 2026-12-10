# Scanner Sandbox Runtime Evaluation — 9 December 2026

**Status:** Desk research only. No vendor selected, account connected, service provisioned or spend authorized.
**Purpose:** Narrow the candidates for a controlled, disposable per-scan proof of concept. This is not a security approval.

## Executive assessment

Two managed candidates merit a technical proof of concept:

1. **Modal Sandboxes — first cost-sensitive technical evaluation.** Modal's Starter plan currently advertises $0 monthly base price and $30/month compute credits. Its sandbox runtime supports gVisor or a per-sandbox microVM, resource-based billing, and outbound network controls. However, domain allowlisting is documented as beta, outbound networking is unrestricted by default, and sandbox CPU/memory pricing is 3x the normal function list price. The default security posture must be changed explicitly and verified. This is a candidate for a no-customer, controlled proof only.
2. **Vercel Sandbox — strongest fit for a Vercel-centric stack, subject to commercial plan cost.** Vercel documents a Firecracker microVM per sandbox, filesystem isolation, deny-all/custom egress policies, and credential brokering that keeps secrets outside the guest. Its Hobby plan is for personal/non-commercial use, so it is not an acceptable production plan for Vorqara. Pro is listed at $20/month, with included usage credits; usage and plan limits still need a workload-specific estimate.

**E2B is a secondary alternative, not the current budget recommendation.** It provides per-session Firecracker microVMs and egress controls. Its public pricing currently lists $100 in one-time Hobby credits and a $150/month Pro plan, before usage, which is less attractive for ongoing low-volume use under the present budget.

No choice should be made from this desk review alone. Vendor claims do not replace adversarial staging tests, contract review, privacy review or an independent security assessment.

## Candidate comparison

| Candidate | Isolation primitive | Network controls | Published entry economics | Initial assessment |
|---|---|---|---|---|
| Modal Sandboxes | gVisor or dedicated microVM per sandbox | Full block, CIDR allowlist; domain allowlist beta | Starter $0/month plus compute, currently $30/month compute credits; sandboxes billed at 3x non-preemptible function rates | Best first PoC candidate if network restrictions can be proven and spend budgets are enforceable |
| Vercel Sandbox | Firecracker microVM per sandbox, dedicated kernel/filesystem | Deny-all and custom domain/CIDR rules; credential brokering available on Pro/Enterprise per Vercel's comparison documentation | Hobby is free but personal/non-commercial; Pro $20/month with $20 included usage credit, then usage-based sandbox charges | Strongest documented egress/credential design, but requires commercial Pro plan and spend controls |
| E2B | Firecracker microVM per sandbox | Per-sandbox allow/deny controls; proxy option described for enterprise | Hobby has $100 one-time credits; Pro $150/month plus usage | Technically capable; not preferred for recurring cost at this stage |

## Security details to validate

### Modal
- Use an explicit microVM runtime for the PoC rather than assuming the default is sufficient; record the exact runtime selection.
- Set full network block during scanner execution unless a documented scanner dependency requires narrowly scoped egress.
- If domain allowlisting is used, confirm beta feature limitations and test IPv4, IPv6, DNS rebinding, redirects, metadata, private ranges and proxy bypass.
- The documentation says sandboxes can be run in gVisor or a microVM. Choose and record one exact runtime per test.
- Confirm sandbox API access does not expose Modal workspace resources or credentials to the workload.
- Set a hard workspace budget and alert/stop policy before any paid experiment. Starter credits are not a guarantee that every related service is free.

### Vercel
- Set `networkPolicy: 'deny-all'` or an explicit deny-by-default custom policy; do not rely on the documented default, which allows outbound traffic.
- Validate credential brokering through the external firewall rather than passing provider tokens into sandbox environment variables.
- Confirm the exact plan feature availability, especially credential transformations and network policy controls.
- Confirm that the current scanner image, Linux dependencies, tool versions, runtime duration, concurrency and region fit supported limits.
- Hobby is not appropriate for a commercial Vorqara workload; use Pro only after budget approval.

### E2B
- Ensure egress allow/deny policies are applied per sandbox and test precedence behavior carefully.
- Do not put provider credentials or control-plane secrets in sandbox environment variables.
- Assess whether the free one-time credit program is appropriate for a limited proof, and calculate recurring Pro plus usage costs before any production design.

## Required PoC architecture (provider-neutral)

- API/queue remains outside the scan environment.
- A trusted checkout stage obtains a short-lived, repository-scoped, read-only credential.
- Checkout produces a pinned immutable source snapshot and strips Git metadata and credentials before scanner execution.
- A new disposable sandbox is created per job attempt.
- Source is mounted or transferred read-only; scratch is private and quota-limited.
- Scanner sandbox receives no API token, database URL, provider token, cloud credential or cross-tenant data.
- Network policy is deny-by-default; scanner egress exceptions are justified and recorded.
- CPU, memory, disk, process count and wall-clock limits are hard enforced.
- Results are bounded, schema-validated and accepted only for the current tenant/job/attempt lease.
- Sandbox is stopped and destroyed after every outcome; cleanup is verified even after timeout, cancellation and orchestrator crash.
- No persistent snapshots or shared writable caches for untrusted customer source unless separately threat-modelled and approved.

## Decision gates before choosing

1. Build a minimal proof using synthetic repositories only; do not connect customer repositories.
2. Verify the actual isolation primitive, not only a provider marketing statement.
3. Verify egress deny rules and metadata/private-network blocking with adversarial probes.
4. Verify credential isolation and ensure secrets never enter the guest.
5. Verify quotas and cleanup under fork bombs, memory pressure, oversized files, timeouts and orchestrator termination.
6. Test the exact scanner binaries and source transfer workflow.
7. Calculate costs for representative small, medium and maximum-size repositories, including idle time, startup, memory, data transfer, snapshots and API/orchestrator charges.
8. Confirm current commercial terms, region availability, data processing terms, retention and incident response.
9. Obtain explicit owner approval for any paid test and independent security review before enabling customer scans.

## Sources reviewed

- Modal Sandboxes: https://modal.com/products/sandboxes
- Modal pricing: https://modal.com/pricing
- Modal sandbox network controls: https://modal.com/docs/guide/sandbox-networking
- Vercel Sandbox documentation: https://vercel.com/docs/sandbox
- Vercel pricing: https://vercel.com/pricing
- Vercel Sandbox security/network features: https://vercel.com/sandbox
- Vercel's Vercel Sandbox vs E2B comparison: https://vercel.com/kb/guide/vercel-sandbox-vs-e2b
- E2B pricing: https://e2b.dev/pricing

Pricing and plan features can change. Re-check official terms immediately before any procurement or test. No spend is approved by this evaluation.
