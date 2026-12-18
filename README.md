# Auditing DNS CNAMEs to Prevent Dangling Subdomain Takeovers (Kiểm toán DNS CNAME để ngăn chiếm đoạt Subdomain treo)

> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-subdomain-takeover-prevention` | **License:** MIT

- **EN:** Detects, remediates, and prevents dangling DNS CNAME, A, and NS records pointing to unclaimed cloud resources (S3, GitHub Pages, Heroku, Azure, Vercel, Fastly) that enable subdomain takeover.
- **VI:** **Kiểm toán DNS CNAME để ngăn chiếm đoạt Subdomain treo** - Phát hiện, xử lý và phòng ngừa bản ghi DNS CNAME, A, NS trỏ tới tài nguyên cloud chưa đăng ký (S3, GitHub Pages, Heroku, Azure, Vercel, Fastly) dễ bị chiếm subdomain.

---

## 1. Overview & Core Capabilities / Tổng quan & Chức năng

This bilingual SEO skill equips AI agents and practitioners with a complete, repeatable execution workflow for **Auditing DNS CNAMEs to Prevent Dangling Subdomain Takeovers** (**Kiểm toán DNS CNAME để ngăn chiếm đoạt Subdomain treo**):
1. **Input Schema Enforcement / Kiểm tra đầu vào:** Validates 4 required input fields before execution begins.
2. **Structured 5-Step Workflow / Quy trình 5 bước chuẩn:** Guides execution from discovery and standards checks through final deliverable generation.
3. **Guardrails & Quality Gate / Kiểm soát chất lượng:** Enforces domain rules, highlights common failure modes, and provides a 4-item verification checklist.

## 2. When to Use & Sample Prompts / Khi nào sử dụng & Câu lệnh mẫu

- Auditing external DNS zones (Route 53, Cloudflare, Cloud DNS) for orphaned records after decommissioning apps or SaaS tools.
- Deprovisioning a cloud bucket, PaaS app, load balancer, or CDN distribution that had a custom subdomain.
- Setting up continuous DNS hygiene monitoring to catch dangling records before attackers claim them.

**Sample Prompts (EN / VI):**
- *"Use `sec-subdomain-takeover-prevention` to execute Auditing DNS CNAMEs to Prevent Dangling Subdomain Takeovers for my current project."*
- *"Áp dụng skill `sec-subdomain-takeover-prevention` (Kiểm toán DNS CNAME để ngăn chiếm đoạt Subdomain treo) cho dự án hiện tại và xuất checklist nghiệm thu."*
- *"Generate the required input template and verification checklist for Auditing DNS CNAMEs to Prevent Dangling Subdomain Takeovers."*

## 3. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn

- Always delete the DNS record FIRST before deleting the underlying cloud resource (S3 bucket, Heroku app, GitHub Pages site, Azure Web App).
- Treat any NXDOMAIN or provider 'There isn't a GitHub Pages site here / NoSuchBucket' response on a subdomain as a live takeover risk.
- Never scope wildcard session cookies (`.example.com`) if third-party hosted subdomains exist under the same parent domain.

## 4. Required Inputs / Dữ liệu đầu vào

| Input Field | Requirement & Format |
| :--- | :--- |
| **DNS Zone Exports** | Full DNS records (CNAME, A, AAAA, NS, MX) from Route 53, Cloudflare, or registrar. |
| **Cloud & SaaS Inventory** | Active S3 buckets, CloudFront/Fastly/Vercel/Netlify/Heroku/GitHub Pages/Azure targets. |
| **Scanner Access** | Ability to run DNS resolution and HTTP fingerprint checks (e.g., subjack, nuclei takeover templates). |
| **Cookie & OAuth Scope** | Whether parent-domain cookies or OAuth redirect URIs include wildcard subdomains. |

**Sample JSON Payload (`input.json`):**
```json
{
  "DNS Zone Exports": "<Full DNS records (CNAME, A, AAAA, NS, MX) from R>",
  "Cloud & SaaS Inventory": "<Active S3 buckets, CloudFront/Fastly/Vercel/Netl>",
  "Scanner Access": "<Ability to run DNS resolution and HTTP fingerpri>",
  "Cookie & OAuth Scope": "<Whether parent-domain cookies or OAuth redirect >"
}
```

## 5. Step-by-Step Workflow / Quy trình thực hiện từng bước

### Step 1: Export and Normalize All DNS Records
  - Export all CNAME, A, AAAA, and NS records across every managed domain and subdomain.
  - Flag all CNAMEs pointing to external SaaS/cloud suffixes (`s3.amazonaws.com`, `github.io`, `herokuapp.com`, `azurewebsites.net`, `pantheonsite.io`, etc.).

### Step 2: Probe for Dangling Targets and Unclaimed Resources
  - Resolve each CNAME target and inspect HTTP/HTTPS responses for provider-specific unclaimed-resource signatures.
  - Check A/AAAA records pointing to ephemeral cloud IPs (e.g., released AWS Elastic IPs or deleted load balancers).

### Step 3: Remediate Dangling Records Immediately
  - Remove orphaned DNS records from the authoritative zone immediately if the service is decommissioned.
  - If the subdomain is still required, re-claim the target resource or replace it with a verified internal endpoint.

### Step 4: Harden Decommissioning and Cookie/OAuth Scopes
  - Update infrastructure-as-code (Terraform) and offboarding runbooks so DNS deletion precedes resource destruction.
  - Remove wildcard `*.example.com` OAuth redirect URIs and migrate sensitive cookies to `__Host-` or exact hostnames.

### Step 5: Schedule Continuous Takeover Monitoring
  - Run automated weekly DNS-to-resource reconciliation and takeover checks in CI/scheduled jobs.
  - Alert on any new CNAME pointing to external third-party hosts without domain-verification TXT records.

## 6. Rules, Formulas & Guardrails / Quy tắc & Định mức kiểm soát

- Decommission Order: 1. Remove DNS Record -> 2. Wait for TTL expiry -> 3. Destroy Cloud Resource (S3/App/EIP).
- Cookie Isolation Rule: Do not set `Domain=.example.com` on auth cookies when marketing/third-party subdomains exist.
- OAuth Redirect Rule: Never allow wildcard subdomain redirect URIs (`https://*.example.com/callback`).

## 7. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu

### Common Pitfalls to Avoid
- [!] Destroying a Terraform S3 bucket or CloudFront distribution in an environment while forgetting manual Route 53 CNAMEs.
- [!] Assuming an HTTP 404 on a subdomain is harmless when the underlying SaaS provider allows anyone to register that bucket/app name.
- [!] Using wildcard `*.example.com` CORS or OAuth rules, amplifying a single marketing subdomain takeover into full account takeover.

### Verification Checklist
- [ ] Audited DNS inventory flagging all external CNAMEs and ephemeral IP targets.
- [ ] Removal or re-provisioning confirmation for every dangling record.
- [ ] Updated decommission runbook and Terraform lifecycle ordering.
- [ ] Automated recurring DNS takeover scan configured in CI/monitoring.

## 8. Installation & Repository Layout / Hướng dẫn Cài đặt & Cấu trúc Kho

### Quick Install / Cài đặt nhanh
```bash
git clone https://github.com/vbc-official/sec-subdomain-takeover-prevention.git
```

- **Antigravity Plugin:** Copy this repository into `%USERPROFILE%\.gemini\config\plugins\sec-subdomain-takeover-prevention` (Windows) or `~/.gemini/config/plugins/sec-subdomain-takeover-prevention` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** Copy `skills/sec-subdomain-takeover-prevention/` into `.agents/skills/sec-subdomain-takeover-prevention` or `.claude/skills/sec-subdomain-takeover-prevention`.

### Repository Layout / Cấu trúc tệp
```text
sec-subdomain-takeover-prevention/
├── SKILL.md                              # Bilingual EN/VI agent instruction specification
├── skills/sec-subdomain-takeover-prevention/SKILL.md         # Plugin-compatible skill path
├── plugin.json                           # Antigravity plugin manifest
├── README.md                             # Bilingual EN/VI user & SEO guide
└── assets/icon.svg
```

## License / Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
