import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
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
};

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

export function buildDetailedAuditReport(payload: Record<string, unknown>): string {
  const summary = validateSkillInput(payload);
  const lines: string[] = [
    `# Audit Report: [${SKILL_SPEC.id}] ${SKILL_SPEC.title}`,
    `- Ready: ${summary.ready}`,
    `- Readiness: ${summary.readinessPercent}%`,
    `- Missing: ${summary.missingFields.join(", ") || "None"}`,
    "",
    "## Workflow Steps",
  ];
  SKILL_SPEC.workflowSteps.forEach((step, idx) => {
    lines.push(`${idx + 1}. **${step.stepTitle}**`);
    step.actions.forEach((a) => lines.push(`   - ${a}`));
  });
  lines.push("", "## Guardrails");
  SKILL_SPEC.rules.forEach((r) => lines.push(`- ${r}`));
  return lines.join("\n");
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}
