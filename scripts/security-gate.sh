#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077

report=${1:?usage: security-gate.sh NEW_ABSOLUTE_REPORT_DIRECTORY WORKSPACE...}
shift
[[ "$report" = /* && $# -gt 0 ]]
repo=$(git rev-parse --show-toplevel)
cd "$repo"
sha=$(git rev-parse HEAD)
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git show -s --format=%ct "$sha")

[[ "$(cargo-audit audit --version)" = *' 0.22.2' ]]
[[ "$(gitleaks version)" = 8.30.1 ]]
[[ "$(cargo-cyclonedx cyclonedx --version)" = *' 0.5.9' ]]
mkdir -- "$report"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/az-supply-chain.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
scratch=$(cd "$scratch" && pwd -P)
mkdir "$scratch/source"
git archive "$sha" | tar -xf - -C "$scratch/source"
# Archive inputs exclude local/generated files, but an export-ignore rule
# must not silently drop tracked files from a supply-chain check.
git ls-tree --name-only -r -z "$sha" | while IFS= read -r -d '' path; do
  if [[ ! -f "$scratch/source/$path" && ! -L "$scratch/source/$path" ]]; then
    printf 'Tracked input missing from source archive\n' >&2
    exit 1
  fi
done
printf '%s\n' "$sha" > "$report/source-commit.txt"
printf 'cargo-audit=0.22.2\ngitleaks=8.30.1\ncargo-cyclonedx=0.5.9\n' > "$report/scanners.txt"
# Fetch fresh advisory data once per run. All workspaces then use identical
# bytes; we deliberately block unscored and lower-severity findings too.
git clone --depth 1 https://github.com/RustSec/advisory-db.git "$scratch/advisory-db"
git -C "$scratch/advisory-db" log -1 --format='%H %cI' > "$report/advisory-db.txt"
advisory_dirty=$(git -C "$scratch/advisory-db" status --porcelain)
[[ -z "$advisory_dirty" ]]

outcome=0

# Scan the tracked snapshot and incoming PR revisions. Redact and never
# upload raw matching strings or scanner-native machine-readable secret reports.
printf '[extend]\nuseDefault = true\n' > "$scratch/gitleaks.toml"
: > "$scratch/gitleaksignore"
gitleaks_flags=(--no-banner --no-color --redact=100 --ignore-gitleaks-allow
  --config "$scratch/gitleaks.toml" --gitleaks-ignore-path "$scratch/gitleaksignore" --exit-code 42)
secret_rc=0
gitleaks dir "${gitleaks_flags[@]}" "$scratch/source" > "$report/secrets-tree.log" 2>&1 || secret_rc=$?
case "$secret_rc" in
  0) printf 'Tracked source secret scan passed\n' ;;
  42) printf 'Tracked source secret scan found potential credentials\n' >&2; outcome=1 ;;
  *) printf 'Tracked source secret scan failed (exit %s)\n' "$secret_rc" >&2; outcome=1 ;;
esac

for workspace in "$@"; do
  case "$workspace" in
    .) name=root; lock=Cargo.lock; toolchain=1.93.0 ;;
    az-consensus) name=az-consensus; lock=az-consensus/Cargo.lock; toolchain=1.96.0 ;;
    *) printf 'Unsupported Cargo workspace: %s\n' "$workspace" >&2; exit 1 ;;
  esac
  dest="$report/$name"
  mkdir "$dest"
  git cat-file -e "$sha:$lock"
  test -s "$scratch/source/$lock"
  (cd "$scratch/source"; sha256sum "$lock") > "$dest/lock.sha256"
  cp "$scratch/source/$lock" "$scratch/$name.lock"
  audit_rc=0
  (
    cd "$scratch"
    cargo-audit audit --no-fetch --file "$scratch/source/$lock" \
      --db "$scratch/advisory-db" --format json
  ) > "$dest/audit.json" 2> "$dest/audit.log" || audit_rc=$?
  if ! jq -e '
        .database["advisory-count"] > 0 and .lockfile["dependency-count"] > 0 and
        .settings.ignore == [] and .settings.severity == null and
        .settings.target_arch == [] and .settings.target_os == [] and
        (.vulnerabilities.count | type == "number") and
        .vulnerabilities.count == (.vulnerabilities.list | length)
      ' "$dest/audit.json" > /dev/null; then
    printf '%s: scanner error (exit %s or invalid coverage)\n' "$name" "$audit_rc" >&2
    outcome=1
  else
    findings=$(jq -r '.vulnerabilities.count' "$dest/audit.json")
    printf '%s: %s vulnerability findings; scanner exit %s\n' "$name" "$findings" "$audit_rc"
    if [[ "$audit_rc" != 0 || "$findings" != 0 ]]; then outcome=1; fi
  fi

  # Resolve the exact Linux release graph with --locked before the SBOM
  # generator (which does not itself expose a --locked flag). Run the latter
  # offline and check that Cargo has not modified the lock before publishing.
  if (
    # errexit is suppressed inside an if condition, even in the subshell.
    cd "$scratch/source/$workspace" || exit 1
    cargo "+$toolchain" metadata --format-version 1 --locked \
      --filter-platform x86_64-unknown-linux-gnu > "$scratch/$name.metadata.json" || exit 1
    CARGO_NET_OFFLINE=true cargo "+$toolchain" cyclonedx \
      --format json --spec-version 1.5 --target x86_64-unknown-linux-gnu \
      --override-filename az-generated-release || exit 1
    cmp "$scratch/source/$lock" "$scratch/$name.lock" || exit 1
    jq -er '[.workspace_members[] as $member |
             .packages[] | select(.id == $member) | .manifest_path] |
            if length > 0 then .[] else error("empty Cargo workspace") end' \
      "$scratch/$name.metadata.json" > "$scratch/$name.manifests" || exit 1
    while IFS= read -r manifest; do
      dir=$(dirname "$manifest")
      case "$dir" in
        "$scratch/source") relative=. ;;
        "$scratch/source/"*) relative=${dir#"$scratch/source/"} ;;
        *) printf 'Unexpected workspace package location\n' >&2; exit 1 ;;
      esac
      mkdir -p "$dest/sbom/$relative" || exit 1
      python3 "$repo/scripts/normalize-security-bom.py" \
        "$scratch/source" "$dir/az-generated-release.json" "$dest/sbom/$relative/release.cdx.json" || exit 1
    done < "$scratch/$name.manifests"
    test -s "$scratch/$name.manifests"
  ) > "$dest/sbom.log" 2>&1; then
    printf '%s: release SBOMs created\n' "$name"
  else
    printf '%s: release SBOM generation or validation failed\n' "$name" >&2
    outcome=1
  fi
done

if [[ -n "${PR_BASE_SHA:-}" ]]; then
  [[ "$PR_BASE_SHA" =~ ^[0-9a-f]{40}$ ]]
  git merge-base --is-ancestor "$PR_BASE_SHA" "$sha"
  pr_rc=0
  gitleaks git "${gitleaks_flags[@]}" --log-opts="$PR_BASE_SHA..$sha" "$repo" \
    > "$report/secrets-pr.log" 2>&1 || pr_rc=$?
  case "$pr_rc" in
    0) printf 'Incoming revision secret scan passed\n' ;;
    42) printf 'Incoming revision secret scan found potential credentials\n' >&2; outcome=1 ;;
    *) printf 'Incoming revision secret scan failed (exit %s)\n' "$pr_rc" >&2; outcome=1 ;;
  esac
fi

if [[ "$outcome" = 0 ]]; then
  printf 'AZ_SUPPLY_CHAIN_GATE_COMPLETE\n'
fi
exit "$outcome"
