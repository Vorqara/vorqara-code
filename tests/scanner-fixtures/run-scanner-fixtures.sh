#!/usr/bin/env bash
set -euo pipefail

IMAGE="${1:-vorqara-code-scanner:ci}"
FIXTURE_DIR="$(cd "$(dirname "$0")" && pwd)"

docker run --rm --entrypoint /bin/sh \
  -v "$FIXTURE_DIR:/fixture:ro" "$IMAGE" -c '
    set -eu
    semgrep scan --config p/default --config /opt/vorqara/semgrep.yml --json --metrics=off --no-git-ignore --disable-nosem /fixture > /tmp/semgrep.json
    grep -q "vorqara.security.eval-with-request-input" /tmp/semgrep.json

    set +e
    osv-scanner scan source -r --no-ignore --config=/opt/vorqara/osv-scanner.toml --format json /fixture > /tmp/osv.json
    status=$?
    set -e
    test "$status" -eq 0 -o "$status" -eq 1
    grep -q "GHSA-35jh-r3h4-6jhm" /tmp/osv.json

    set +e
    gitleaks dir --config /opt/vorqara/gitleaks.toml --gitleaks-ignore-path /opt/vorqara/gitleaks-ignore --ignore-gitleaks-allow --report-format json --report-path /tmp/gitleaks.json --redact=100 /fixture
    status=$?
    set -e
    test "$status" -eq 0 -o "$status" -eq 1
    grep -q "github-pat" /tmp/gitleaks.json
    ! grep -q "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ab" /tmp/gitleaks.json
  '

echo "All scanner fixture checks passed."
