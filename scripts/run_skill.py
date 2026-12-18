#!/usr/bin/env python3
"""Python runner and input validator for sec-subdomain-takeover-prevention."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "172",
  "slug": "sec-subdomain-takeover-prevention",
  "title": "Auditing DNS CNAMEs to Prevent Dangling Subdomain Takeovers",
  "description": "Detects, remediates, and prevents dangling DNS CNAME, A, and NS records pointing to unclaimed cloud resources (S3, GitHub Pages, Heroku, Azure, Vercel, Fastly) that enable subdomain takeover.",
  "category": "Cybersecurity & AppSec",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "DNS Zone Exports",
      "detail": "Full DNS records (CNAME, A, AAAA, NS, MX) from Route 53, Cloudflare, or registrar."
    },
    {
      "field": "Cloud & SaaS Inventory",
      "detail": "Active S3 buckets, CloudFront/Fastly/Vercel/Netlify/Heroku/GitHub Pages/Azure targets."
    },
    {
      "field": "Scanner Access",
      "detail": "Ability to run DNS resolution and HTTP fingerprint checks (e.g., subjack, nuclei takeover templates)."
    },
    {
      "field": "Cookie & OAuth Scope",
      "detail": "Whether parent-domain cookies or OAuth redirect URIs include wildcard subdomains."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Export and Normalize All DNS Records",
      "actions": [
        "Export all CNAME, A, AAAA, and NS records across every managed domain and subdomain.",
        "Flag all CNAMEs pointing to external SaaS/cloud suffixes (`s3.amazonaws.com`, `github.io`, `herokuapp.com`, `azurewebsites.net`, `pantheonsite.io`, etc.)."
      ]
    },
    {
      "stepTitle": "Probe for Dangling Targets and Unclaimed Resources",
      "actions": [
        "Resolve each CNAME target and inspect HTTP/HTTPS responses for provider-specific unclaimed-resource signatures.",
        "Check A/AAAA records pointing to ephemeral cloud IPs (e.g., released AWS Elastic IPs or deleted load balancers)."
      ]
    },
    {
      "stepTitle": "Remediate Dangling Records Immediately",
      "actions": [
        "Remove orphaned DNS records from the authoritative zone immediately if the service is decommissioned.",
        "If the subdomain is still required, re-claim the target resource or replace it with a verified internal endpoint."
      ]
    },
    {
      "stepTitle": "Harden Decommissioning and Cookie/OAuth Scopes",
      "actions": [
        "Update infrastructure-as-code (Terraform) and offboarding runbooks so DNS deletion precedes resource destruction.",
        "Remove wildcard `*.example.com` OAuth redirect URIs and migrate sensitive cookies to `__Host-` or exact hostnames."
      ]
    },
    {
      "stepTitle": "Schedule Continuous Takeover Monitoring",
      "actions": [
        "Run automated weekly DNS-to-resource reconciliation and takeover checks in CI/scheduled jobs.",
        "Alert on any new CNAME pointing to external third-party hosts without domain-verification TXT records."
      ]
    }
  ],
  "rules": [
    "Decommission Order: 1. Remove DNS Record -> 2. Wait for TTL expiry -> 3. Destroy Cloud Resource (S3/App/EIP).",
    "Cookie Isolation Rule: Do not set `Domain=.example.com` on auth cookies when marketing/third-party subdomains exist.",
    "OAuth Redirect Rule: Never allow wildcard subdomain redirect URIs (`https://*.example.com/callback`)."
  ],
  "pitfalls": [
    "Destroying a Terraform S3 bucket or CloudFront distribution in an environment while forgetting manual Route 53 CNAMEs.",
    "Assuming an HTTP 404 on a subdomain is harmless when the underlying SaaS provider allows anyone to register that bucket/app name.",
    "Using wildcard `*.example.com` CORS or OAuth rules, amplifying a single marketing subdomain takeover into full account takeover."
  ],
  "checklist": [
    "Audited DNS inventory flagging all external CNAMEs and ephemeral IP targets.",
    "Removal or re-provisioning confirmation for every dangling record.",
    "Updated decommission runbook and Terraform lifecycle ordering.",
    "Automated recurring DNS takeover scan configured in CI/monitoring."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
