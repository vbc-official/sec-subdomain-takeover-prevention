#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="172"
SKILL_SLUG="sec-subdomain-takeover-prevention"
REPO_URL="https://github.com/vbc-official/sec-subdomain-takeover-prevention.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "DNS Zone Exports" "Full DNS records (CNAME, A, AAAA, NS, MX) from Route 53, Cloudflare, or registrar."
  printf '  - %s: %s\n' "Cloud & SaaS Inventory" "Active S3 buckets, CloudFront/Fastly/Vercel/Netlify/Heroku/GitHub Pages/Azure targets."
  printf '  - %s: %s\n' "Scanner Access" "Ability to run DNS resolution and HTTP fingerprint checks (e.g., subjack, nuclei takeover templates)."
  printf '  - %s: %s\n' "Cookie & OAuth Scope" "Whether parent-domain cookies or OAuth redirect URIs include wildcard subdomains."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Audited DNS inventory flagging all external CNAMEs and ephemeral IP targets."
  printf '%s\n' "2. [ ] Removal or re-provisioning confirmation for every dangling record."
  printf '%s\n' "3. [ ] Updated decommission runbook and Terraform lifecycle ordering."
  printf '%s\n' "4. [ ] Automated recurring DNS takeover scan configured in CI/monitoring."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
