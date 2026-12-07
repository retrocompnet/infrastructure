#!/usr/bin/env bash
# Validate all RCN Kubernetes manifests (raw YAML and rendered Kustomize output)
# against the CUE schema & security/quorum/zero-key policy suite, and verify that
# all negative policy fixtures in testdata/ are rejected.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
K8S_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
SCHEMA="${SCRIPT_DIR}/rcn_k8s.cue"
TESTDATA_DIR="${SCRIPT_DIR}/testdata"

# Resolve cue binary (prefer $CUE, PATH, GOPATH/bin, or `go run`).
if [[ -n "${CUE:-}" ]]; then
    read -r -a CUE_CMD <<< "${CUE}"
elif command -v cue >/dev/null 2>&1; then
    CUE_CMD=(cue)
elif command -v go >/dev/null 2>&1 && [[ -x "$(go env GOPATH)/bin/cue" ]]; then
    CUE_CMD=("$(go env GOPATH)/bin/cue")
elif command -v go >/dev/null 2>&1; then
    CUE_CMD=(go run cuelang.org/go/cmd/cue@v0.16.1)
else
    echo "ERROR: cue CLI not found (install cue or Go to run cuelang.org/go/cmd/cue@v0.16.1)" >&2
    exit 1
fi

echo "==> Using CUE: ${CUE_CMD[*]} ($("${CUE_CMD[@]}" version | head -n 1))"

# 1. Validate every raw YAML manifest in infrastructure/k8s/*.yaml
echo "==> Validating raw manifests in ${K8S_DIR}/*.yaml"
manifest_count=0
for manifest in "${K8S_DIR}"/*.yaml; do
    base="$(basename "${manifest}")"
    "${CUE_CMD[@]}" vet -c -d '#Resource' "${SCHEMA}" "${manifest}"
    echo "  PASS  ${base}"
    manifest_count=$((manifest_count + 1))
done
if [[ "${manifest_count}" -eq 0 ]]; then
    echo "ERROR: no *.yaml manifests found in ${K8S_DIR}" >&2
    exit 1
fi

# 2. Validate rendered `kubectl kustomize` output
echo "==> Validating rendered 'kubectl kustomize ${K8S_DIR}' output"
if ! command -v kubectl >/dev/null 2>&1; then
    echo "ERROR: kubectl not found in PATH" >&2
    exit 1
fi
rendered="$(kubectl kustomize "${K8S_DIR}")"
printf '%s\n' "${rendered}" | "${CUE_CMD[@]}" vet -c -d '#Resource' "${SCHEMA}" yaml: -
echo "  PASS  kubectl kustomize (${K8S_DIR})"

# 3. Verify every negative policy fixture in testdata/ is REJECTED
echo "==> Verifying negative policy fixtures in ${TESTDATA_DIR}/*.yaml are rejected"
neg_count=0
for fixture in "${TESTDATA_DIR}"/*.yaml; do
    base="$(basename "${fixture}")"
    if err_out="$("${CUE_CMD[@]}" vet -c -d '#Resource' "${SCHEMA}" "${fixture}" 2>&1)"; then
        echo "  FAIL  ${base}: EXPECTED rejection, but cue vet PASSED!" >&2
        exit 1
    else
        first_err="$(printf '%s\n' "${err_out}" | head -n 1)"
        echo "  PASS  ${base} rejected (${first_err})"
    fi
    neg_count=$((neg_count + 1))
done
if [[ "${neg_count}" -eq 0 ]]; then
    echo "ERROR: no negative fixtures found in ${TESTDATA_DIR}" >&2
    exit 1
fi

echo "==> All checks passed (${manifest_count} manifests + kustomize output valid; ${neg_count} negative fixtures rejected)."
