# SMX - Security Master eXtension

**Security arsenal for Kiro — bug hunting, pentesting, and finding flaws in apps & web.**  
**NEW: Tech-First Scanning Methodology - Identify technologies before testing!**

SMX merges two upstream skill sets into one Kiro-native bundle and adds the glue to use them:
an orchestrator, a portable steering installer, deterministic terminal tooling, and a pentest
**report generator that outputs HTML + PDF**.

## 🚀 Tech-First Scanning (NEW FEATURE)

SMX now performs **technology stack scanning FIRST** before any security testing:

```bash
# Run tech stack scanner
python3 tools/tech_stack_scanner.py https://target.com

# Output: Web server, frameworks, languages, CVEs, risk score
# Result: Targeted testing plan based on actual technologies
```

**Benefits:**
- ✅ **Efficient**: No wasted time on irrelevant tests
- ✅ **Targeted**: Focus on framework-specific vulnerabilities  
- ✅ **Informed**: Decisions based on actual tech stack
- ✅ **Proactive**: Identify outdated components immediately

**Detects:** Web servers, programming languages, JS/CSS frameworks, security headers, SSL/TLS config, and cross-references with known CVEs.

## 🏢 ENTERPRISE & RED TEAM CAPABILITIES (NEW!)

SMX now includes comprehensive enterprise security assessment capabilities:

### Cloud Security Assessment
```bash
# AWS security scan
python3 tools/cloud_scanner.py --provider aws

# Azure security scan  
python3 tools/cloud_scanner.py --provider azure

# GCP security scan
python3 tools/cloud_scanner.py --provider gcp

# Auto-detect cloud provider
python3 tools/cloud_scanner.py --auto-detect
```

### Enterprise Security Modules
```bash
# Full enterprise assessment
python3 tools/smx_enterprise.py full --target <network>

# Active Directory assessment
python3 tools/smx_enterprise.py ad --domain <domain>

# Network security assessment
python3 tools/smx_enterprise.py network --target <host>

# Container/Kubernetes assessment
python3 tools/smx_enterprise.py container --kubeconfig <file>

# CI/CD pipeline assessment
python3 tools/smx_enterprise.py cicd --url <jenkins_url>
```

### Enterprise Features:
✅ **Cloud Security**: AWS, Azure, GCP IAM, storage, configuration auditing
✅ **Active Directory**: Reconnaissance, exploitation, persistence techniques
✅ **Network Security**: VPN appliances, network devices, segmentation testing
✅ **Container Security**: Kubernetes, Docker security assessment
✅ **CI/CD Security**: Jenkins, GitHub Actions, GitLab pipeline testing
✅ **Defense Evasion**: AMSI bypass, ETW bypass, process hiding techniques
✅ **Enterprise Reporting**: MITRE ATT&CK mapping, executive summaries

- **97 skills** = 85 from [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)
  (external web/API/red-team surface, 681 disclosed-report patterns) + 12 from
  [ARTEX](https://github.com/BaaRai/ARTEX) (binary reverse-engineering, deep source audit,
  automated breadth recon, API discovery/abuse, patch-diff, LFI→RCE) — they cover each other's gaps.
- **Kiro-native** — each skill is a self-contained `inclusion: auto` steering file. Describe what
  you're testing in plain language and the matching skill loads automatically. No invocation by name.
- **Reports** — `tools/smx_report.py` turns validated findings into a CVSS-3.1-scored report as a
  self-contained HTML file and a print-ready PDF.

> **Authorized use only.** Use SMX only on assets you own or have written authorization to test
> (bug-bounty in-scope assets, a signed engagement letter, CTFs, your own infra). The orchestrator
> enforces an authorization gate and a 7-question validation gate before anything is reported.

---

## Install into Kiro

Clone, then install the steering (self-contained — portable to any machine):

```bash
git clone https://github.com/<your-user>/SMX.git
cd SMX

# user-level — available in every Kiro project on this machine
bash install.sh                     # macOS/Linux
pwsh ./install.ps1                  # Windows

# or into a single project's workspace
bash install.sh --workspace /path/to/project
```

Restart Kiro (or reload the workspace) so it reads the new steering from `~/.kiro/steering/`.
Uninstall with `bash install.sh --uninstall`.

### Use it
Open Kiro in a project and just describe the work:

```
> Authorized pentest of app.acme.example (in scope). Start recon and rank the surface.
> I see /api/users/{id} in the JS bundle — test it for IDOR with two accounts.
> Here's a binary from the firmware — what parses untrusted input?   (loads the ghidra/rea skills)
```

The orchestrator (`smx-bug-hunter`) walks the 6-phase workflow — **scope → recon → hunt →
validate → capture → report** — and routes to the right per-class skill.

---

## Reporting (HTML + PDF)

```bash
python3 tools/smx_report.py reports/samples/findings.sample.json --out reports/acme-2026-05
# -> reports/acme-2026-05.html  and  reports/acme-2026-05.pdf
```

Writes a cover page, executive summary, severity dashboard, scope, methodology, a findings table,
and detailed per-finding sections (CVSS 3.1 vector + computed base score, affected asset,
reproduction/PoC, impact, remediation, CWE/OWASP references). PDF rendering uses headless
Chrome/Chromium/Edge if present; otherwise open the HTML and print to PDF. Schema and a worked
example: [`reports/README.md`](reports/README.md).

---

## Terminal tooling (optional, LLM-free)

Bundled from Claude-BugHunter; they locate `skills/` relative to this repo, so they work from the clone:

```bash
python3 scripts/cbh.py recon example.com        # passive recon + live-host probe
python3 scripts/cbh.py classify "https://api.example.com/v1/users/42?next=…"   # URL -> skills
python3 scripts/cbh.py triage findings/x.md     # 7-Question Gate
python3 engine/engine.py --scope engagement.json             # deterministic attack-surface map ($0)
python3 tools/kb.py cwe CWE-89                   # knowledge lookup: CWE / WSTG / ATT&CK
```

## Knowledge base (CWE · OWASP WSTG · MITRE ATT&CK)

`knowledge/data/` bundles 956 CWE weaknesses, 133 OWASP WSTG test cases, and 706 MITRE ATT&CK
techniques for classifying and mapping findings (feeds the `cwe`/`owasp` fields in reports). Query
it with `tools/kb.py`. These datasets keep their **own licenses** (MITRE permission / OWASP
CC-BY-SA-4.0) — see [`knowledge/NOTICE`](knowledge/NOTICE) and `knowledge/licenses/`; they are
**not** under SMX's AGPL-3.0.

The `engine --hunt` agent path expects the Claude CLI and is optional; the map works without it.

---

## Layout

```
SMX/
├─ skills/            97 merged skill folders (full upstream content)
├─ steering/          orchestrator + 97 self-contained Kiro steering files
├─ tools/
│  ├─ gen_steering.py   regenerate steering from skills/ (run after editing a skill)
│  └─ smx_report.py     findings JSON -> HTML + PDF
├─ reports/           report schema, samples, and your generated reports
├─ cbh/, scripts/, docs/disclosed-reports/, engine/   bundled terminal tooling
├─ install.sh / install.ps1
├─ LICENSE (AGPL-3.0)  ·  CREDITS.md  ·  README.md
```

Regenerate steering after changing any skill: `python3 tools/gen_steering.py`.

---

## License & attribution

SMX is a combined work that includes AGPL-3.0 content from ARTEX, so **the distribution is licensed
under [GNU AGPL-3.0](LICENSE)**. Claude-BugHunter components are MIT / CC BY 4.0 and are attributed
in [CREDITS.md](CREDITS.md); each generated steering file is tagged with its source. If you fork,
redistribute, or host SMX as a service, keep the license and attribution and make source available.

Not affiliated with or endorsed by the upstream authors. All credit for the skill content goes to
**Sachin Sharma (Claude-BugHunter)** and **BaaRai (ARTEX)**.
