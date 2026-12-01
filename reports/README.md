# SMX report generator

Turn validated findings into a professional penetration-test report — a self-contained
**HTML** file and a print-ready **PDF**.

```bash
python3 tools/smx_report.py <findings.json> --out reports/<name>
# writes reports/<name>.html and reports/<name>.pdf
python3 tools/smx_report.py <findings.json> --no-pdf     # HTML only
```

- **CVSS 3.1** base scores are computed from each finding's `cvss_vector`; severity (Critical/
  High/Medium/Low/None) is derived from the score. If a finding has no vector, its `severity`
  field is used as-is.
- Findings are sorted by severity. The report has a cover page, executive summary, severity
  dashboard, scope, methodology, a findings overview table, and detailed per-finding sections.
- **PDF** uses headless Chrome/Chromium/Edge if one is on `PATH`. If none is found, the HTML is
  still written — open it in any browser and "Print → Save as PDF".

## Findings JSON schema

```jsonc
{
  "engagement": {
    "title": "Web Application Penetration Test — Acme Store",  // report title
    "client": "Acme Corp",
    "tester": "your-handle (SMX)",
    "date_start": "2026-05-10",            // optional
    "date_end": "2026-05-14",              // optional
    "classification": "CONFIDENTIAL",      // optional, shown on cover + footer
    "scope": ["https://app.acme.example", "*.acme.example"],
    "out_of_scope": ["https://blog.acme.example"],
    "executive_summary": "free text (optional; auto-generated if omitted)",
    "methodology": "free text (optional; sensible default if omitted)"
  },
  "findings": [
    {
      "id": "SMX-001",                                   // optional; auto-numbered if omitted
      "title": "IDOR exposes other customers' orders",
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",  // drives score + severity
      "severity": "High",                                // fallback only if no cvss_vector
      "asset": "https://api.acme.example/v1/orders/{id}",
      "cwe": "CWE-639",                                  // optional
      "owasp": "A01:2021 — Broken Access Control",       // optional
      "status": "Open",                                  // optional (Open/Fixed/Accepted…)
      "description": "what the issue is",
      "reproduction": ["step 1", "step 2"],              // array -> numbered steps, or a string
      "evidence": "what proved it (reference redacted screenshots by filename)",
      "impact": "business impact",
      "remediation": "how to fix",
      "references": ["https://owasp.org/..."]            // optional
    }
  ]
}
```

### Text formatting in fields
String fields (`description`, `impact`, `remediation`, `evidence`, `executive_summary`,
`methodology`) support blank-line paragraphs, `` `inline code` ``, and triple-backtick code
blocks. Everything is HTML-escaped, so pasting raw requests/responses is safe. `reproduction`
and `evidence` may be a single string or an array (rendered as numbered steps).

A full working example is in [`samples/findings.sample.json`](samples/findings.sample.json);
`samples/acme-2026-05.html` / `.pdf` are its rendered output.

> Capture and **redact** evidence before putting it in a finding — see the `evidence-hygiene`
> skill (cookie redaction, PII black-bars, HAR sanitization). The report embeds whatever you give it.
