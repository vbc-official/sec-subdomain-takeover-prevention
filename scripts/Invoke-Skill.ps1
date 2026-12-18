<#
.SYNOPSIS
PowerShell runner for standalone skill repository sec-subdomain-takeover-prevention.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/sec-subdomain-takeover-prevention'
)

$ErrorActionPreference = 'Stop'
$SkillId = '172'
$SkillSlug = 'sec-subdomain-takeover-prevention'
$RepoUrl = 'https://github.com/vbc-official/sec-subdomain-takeover-prevention.git'

$RequiredInputs = @(
    @{ Field = 'DNS Zone Exports'; Detail = 'Full DNS records (CNAME, A, AAAA, NS, MX) from Route 53, Cloudflare, or registrar.' },
    @{ Field = 'Cloud & SaaS Inventory'; Detail = 'Active S3 buckets, CloudFront/Fastly/Vercel/Netlify/Heroku/GitHub Pages/Azure targets.' },
    @{ Field = 'Scanner Access'; Detail = 'Ability to run DNS resolution and HTTP fingerprint checks (e.g., subjack, nuclei takeover templates).' },
    @{ Field = 'Cookie & OAuth Scope'; Detail = 'Whether parent-domain cookies or OAuth redirect URIs include wildcard subdomains.' }
)
$Checklist = @(
    'Audited DNS inventory flagging all external CNAMEs and ephemeral IP targets.',
    'Removal or re-provisioning confirmation for every dangling record.',
    'Updated decommission runbook and Terraform lifecycle ordering.',
    'Automated recurring DNS takeover scan configured in CI/monitoring.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Auditing DNS CNAMEs to Prevent Dangling Subdomain Takeovers'
            Category = 'Cybersecurity & AppSec'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
