#!/usr/bin/env bash
# Verify the pushed index: the release workflow's keyless signature and the provenance must
# verify, and a signer that did not sign must NOT verify (a check that cannot fail is not one).
set -euo pipefail
[[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]]
ref="$IMAGE@$DIGEST"
signer="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/$WORKFLOW@$GITHUB_REF"
issuer=https://token.actions.githubusercontent.com

eventually() { # Docker Hub can serve a fresh signature a few seconds late.
  local _
  for _ in 1 2 3 4 5 6; do "$@" >/dev/null 2>&1 && return 0; sleep 10; done
  "$@" >/dev/null
}
status=0
eventually cosign verify --certificate-identity "$signer" --certificate-oidc-issuer "$issuer" "$ref" || status=1
if cosign verify --certificate-identity "$signer-not" --certificate-oidc-issuer "$issuer" "$ref" >/dev/null 2>&1; then
  echo "::error::cosign accepted a signer that did not sign $ref"
  status=1
fi
eventually gh attestation verify "oci://index.docker.io/$ref" -R "$GITHUB_REPOSITORY" \
  --bundle-from-oci --signer-workflow "$GITHUB_REPOSITORY/$WORKFLOW" || status=1
[ "$status" = 0 ] && echo "verified $ref (signer $signer)"
exit "$status"
