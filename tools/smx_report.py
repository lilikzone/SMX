#!/usr/bin/env python3
"""SMX pentest report generator — findings JSON -> self-contained HTML + print-ready PDF.

Usage
-----
    python3 tools/smx_report.py findings.json --out reports/acme-2026-05
    # writes reports/acme-2026-05.html and reports/acme-2026-05.pdf

The findings schema is documented in reports/README.md. CVSS 3.1 base scores are
computed from each finding's `cvss_vector`; severity falls back to an explicit
`severity` field when no vector is given. PDF is produced with headless Chrome/
Chromium if one is found on PATH; otherwise the HTML is still written and you can
print it to PDF from any browser.

Stdlib only. No network, no third-party packages.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import html
import json
import math
import pathlib
import re
import shutil
import subprocess
import sys

# ---------------------------------------------------------------------------
# CVSS 3.1 base-score calculator
# ---------------------------------------------------------------------------
_CVSS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "PR_U": {"N": 0.85, "L": 0.62, "H": 0.27},   # scope unchanged
    "PR_C": {"N": 0.85, "L": 0.68, "H": 0.50},   # scope changed
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.00},
}


def _roundup(x: float) -> float:
    """Official CVSS 3.1 roundup to one decimal place."""
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def severity_for(score: float) -> str:
    if score <= 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def cvss31_base(vector: str) -> tuple[float, str] | None:
    """Return (base_score, severity) for a CVSS:3.x vector, or None if unparseable."""
    try:
        parts = {}
        for seg in vector.strip().split("/"):
            if ":" in seg:
                k, v = seg.split(":", 1)
                parts[k] = v
        av = _CVSS["AV"][parts["AV"]]
        ac = _CVSS["AC"][parts["AC"]]
        ui = _CVSS["UI"][parts["UI"]]
        scope_changed = parts["S"] == "C"
        pr = _CVSS["PR_C" if scope_changed else "PR_U"][parts["PR"]]
        c = _CVSS["CIA"][parts["C"]]
        i = _CVSS["CIA"][parts["I"]]
        a = _CVSS["CIA"][parts["A"]]
    except (KeyError, IndexError):
        return None

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0, "None"
    raw = (impact + exploitability) if not scope_changed else 1.08 * (impact + exploitability)
    score = _roundup(min(raw, 10.0))
    return score, severity_for(score)


# ---------------------------------------------------------------------------
# tiny markdown-ish renderer (safe: everything is HTML-escaped first)
# ---------------------------------------------------------------------------
def render_text(value) -> str:
    """Render a string or list of strings into safe HTML.

    Lists become <ol> steps. Strings support blank-line paragraphs, ``` fenced
    code blocks, and `inline code`. All content is HTML-escaped.
    """
    if value is None:
        return ""
    if isinstance(value, list):
        items = "".join(f"<li>{render_inline(str(x))}</li>" for x in value)
        return f"<ol class='steps'>{items}</ol>"
    text = str(value)
    out = []
    for block in re.split(r"\n\s*\n", text.strip()):
        if block.strip().startswith("```"):
            code = re.sub(r"^```[^\n]*\n?|\n?```$", "", block.strip())
            out.append(f"<pre><code>{html.escape(code)}</code></pre>")
        else:
            out.append(f"<p>{render_inline(block)}</p>")
    return "".join(out)


def render_inline(text: str) -> str:
    esc = html.escape(text)
    esc = re.sub(r"`([^`]+)`", r"<code>\1</code>", esc)
    esc = esc.replace("\n", "<br>")
    return esc


# ---------------------------------------------------------------------------
# HTML assembly
# ---------------------------------------------------------------------------
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "None": 4, "Info": 4}
SEV_COLOR = {
    "Critical": "#b00020", "High": "#e8590c", "Medium": "#f08c00",
    "Low": "#2f9e44", "None": "#868e96", "Info": "#868e96",
}

CSS = """
:root{--c-crit:#b00020;--c-high:#e8590c;--c-med:#f08c00;--c-low:#2f9e44;--c-none:#868e96;--ink:#1a1a1a;--muted:#555;--line:#e3e3e3;--accent:#6b34db}
*{box-sizing:border-box}
body{font:15px/1.6 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:var(--ink);margin:0;background:#fff}
.wrap{max-width:900px;margin:0 auto;padding:48px 40px}
h1,h2,h3{line-height:1.25;color:#111}
h1{font-size:30px;margin:0 0 4px}
h2{font-size:22px;margin:40px 0 12px;padding-bottom:6px;border-bottom:2px solid var(--line)}
h3{font-size:17px;margin:0}
code{background:#f3f0fb;color:#4b2a9e;padding:1px 5px;border-radius:4px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.9em}
pre{background:#1e1e2e;color:#e6e6f0;padding:14px 16px;border-radius:8px;overflow:auto;font-size:13px}
pre code{background:none;color:inherit;padding:0}
a{color:var(--accent);text-decoration:none}
table{border-collapse:collapse;width:100%;margin:12px 0;font-size:14px}
th,td{border:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}
th{background:#faf8ff}
.cover{min-height:92vh;display:flex;flex-direction:column;justify-content:center}
.cover .brand{font-weight:800;letter-spacing:.14em;color:var(--accent);font-size:14px}
.cover h1{font-size:40px;margin:14px 0 8px}
.cover .meta{margin-top:28px;font-size:15px;color:var(--muted)}
.cover .meta b{color:var(--ink)}
.classbar{display:inline-block;margin-top:24px;padding:6px 14px;border:1px solid var(--c-crit);color:var(--c-crit);border-radius:4px;font-weight:700;letter-spacing:.08em;font-size:12px}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;color:#fff;font-weight:700;font-size:12px;letter-spacing:.03em}
.dash{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}
.card{flex:1;min-width:120px;border:1px solid var(--line);border-radius:10px;padding:14px 16px;text-align:center}
.card .n{font-size:30px;font-weight:800;line-height:1}
.card .l{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;margin-top:4px}
.finding{border:1px solid var(--line);border-radius:12px;padding:22px 24px;margin:18px 0;page-break-inside:avoid}
.finding .hd{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:6px}
.finding .score{margin-left:auto;font-weight:800;font-size:15px}
.kv{display:grid;grid-template-columns:140px 1fr;gap:4px 14px;margin:10px 0;font-size:14px}
.kv dt{color:var(--muted)}
.sub{font-weight:700;color:#111;margin:16px 0 4px;font-size:14px;text-transform:uppercase;letter-spacing:.04em}
.steps{margin:6px 0 6px 2px;padding-left:20px}
.muted{color:var(--muted)}
.footer{margin-top:40px;padding-top:14px;border-top:1px solid var(--line);font-size:12px;color:var(--muted)}
@page{size:A4;margin:16mm 14mm}
@media print{.wrap{max-width:none;padding:0}.cover{min-height:94vh}h2{page-break-after:avoid}}
"""


def badge(sev: str) -> str:
    color = SEV_COLOR.get(sev, "#868e96")
    return f"<span class='badge' style='background:{color}'>{html.escape(sev)}</span>"


def build_html(data: dict) -> str:
    eng = data.get("engagement", {})
    findings = list(data.get("findings", []))

    # resolve severity + score per finding
    for f in findings:
        vec = f.get("cvss_vector", "").strip()
        res = cvss31_base(vec) if vec else None
        if res:
            f["_score"], f["_sev"] = res
        else:
            f["_score"], f["_sev"] = None, f.get("severity", "Info").capitalize()
    findings.sort(key=lambda f: (SEV_ORDER.get(f["_sev"], 5),
                                 -(f["_score"] or 0)))

    counts = {k: 0 for k in ["Critical", "High", "Medium", "Low", "None"]}
    for f in findings:
        counts[f["_sev"]] = counts.get(f["_sev"], 0) + 1

    title = html.escape(eng.get("title", "Penetration Test Report"))
    client = html.escape(eng.get("client", "—"))
    tester = html.escape(eng.get("tester", "SMX"))
    classification = html.escape(eng.get("classification", "CONFIDENTIAL"))
    today = _dt.date.today().isoformat()
    period = " – ".join(x for x in [eng.get("date_start"), eng.get("date_end")] if x) or today

    def scope_list(key):
        items = eng.get(key, [])
        if not items:
            return "<p class='muted'>—</p>"
        return "<ul>" + "".join(f"<li><code>{html.escape(str(s))}</code></li>" for s in items) + "</ul>"

    # cover
    out = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'>",
           f"<meta name='viewport' content='width=device-width,initial-scale=1'>",
           f"<title>{title}</title><style>{CSS}</style></head><body><div class='wrap'>"]
    out.append(
        f"<section class='cover'><div class='brand'>SMX · SECURITY ASSESSMENT</div>"
        f"<h1>{title}</h1>"
        f"<div class='meta'>"
        f"<div><b>Client:</b> {client}</div>"
        f"<div><b>Assessment period:</b> {html.escape(period)}</div>"
        f"<div><b>Tester:</b> {tester}</div>"
        f"<div><b>Report date:</b> {today}</div>"
        f"<div><b>Findings:</b> {len(findings)}</div>"
        f"</div><div class='classbar'>{classification}</div></section>"
    )

    # executive summary
    out.append("<h2>1. Executive summary</h2>")
    if eng.get("executive_summary"):
        out.append(render_text(eng["executive_summary"]))
    else:
        tot = len(findings)
        crit_high = counts["Critical"] + counts["High"]
        out.append(render_text(
            f"This report presents the results of an authorized security assessment of {eng.get('client','the target')}. "
            f"A total of {tot} finding(s) were identified, of which {crit_high} were rated High or Critical. "
            f"Each finding below includes a CVSS 3.1 score, reproduction steps, impact, and remediation guidance."
        ))
    # dashboard
    cards = "".join(
        f"<div class='card'><div class='n' style='color:{SEV_COLOR[k]}'>{counts[k]}</div>"
        f"<div class='l'>{k}</div></div>"
        for k in ["Critical", "High", "Medium", "Low", "None"]
    )
    out.append(f"<div class='dash'>{cards}</div>")

    # scope
    out.append("<h2>2. Scope</h2>")
    out.append("<div class='sub'>In scope</div>" + scope_list("scope"))
    out.append("<div class='sub'>Out of scope</div>" + scope_list("out_of_scope"))

    # methodology
    out.append("<h2>3. Methodology</h2>")
    out.append(render_text(eng.get("methodology") or
               "Testing followed the SMX 6-phase workflow (scope → recon → hunt → validate → "
               "capture → report). Each candidate finding passed a 7-question validation gate "
               "before inclusion; blind classes required out-of-band confirmation. Techniques map "
               "to OWASP WSTG, the OWASP Top 10, and MITRE ATT&CK where applicable."))

    # findings summary table
    out.append("<h2>4. Findings overview</h2>")
    rows = []
    for idx, f in enumerate(findings, 1):
        fid = html.escape(str(f.get("id", f"SMX-{idx:03d}")))
        sc = f"{f['_score']:.1f}" if f["_score"] is not None else "—"
        rows.append(
            f"<tr><td>{fid}</td><td>{html.escape(f.get('title','(untitled)'))}</td>"
            f"<td>{badge(f['_sev'])}</td><td>{sc}</td>"
            f"<td><code>{html.escape(str(f.get('asset','—')))}</code></td>"
            f"<td>{html.escape(str(f.get('status','Open')))}</td></tr>"
        )
    out.append("<table><thead><tr><th>ID</th><th>Finding</th><th>Severity</th>"
               "<th>CVSS</th><th>Affected asset</th><th>Status</th></tr></thead><tbody>"
               + "".join(rows) + "</tbody></table>")

    # detailed findings
    out.append("<h2>5. Detailed findings</h2>")
    for idx, f in enumerate(findings, 1):
        fid = html.escape(str(f.get("id", f"SMX-{idx:03d}")))
        sc = f"CVSS {f['_score']:.1f}" if f["_score"] is not None else ""
        vec = html.escape(f.get("cvss_vector", ""))
        kv = []
        kv.append(f"<dt>Affected asset</dt><dd><code>{html.escape(str(f.get('asset','—')))}</code></dd>")
        if f.get("cwe"):
            kv.append(f"<dt>CWE</dt><dd>{html.escape(str(f['cwe']))}</dd>")
        if f.get("owasp"):
            kv.append(f"<dt>OWASP</dt><dd>{html.escape(str(f['owasp']))}</dd>")
        if vec:
            kv.append(f"<dt>CVSS vector</dt><dd><code>{vec}</code></dd>")
        kv.append(f"<dt>Status</dt><dd>{html.escape(str(f.get('status','Open')))}</dd>")

        sect = [f"<div class='finding' id='{fid}'>"
                f"<div class='hd'><h3>{fid} — {html.escape(f.get('title','(untitled)'))}</h3>"
                f"{badge(f['_sev'])}<span class='score' style='color:{SEV_COLOR.get(f['_sev'])}'>{sc}</span></div>"
                f"<dl class='kv'>{''.join(kv)}</dl>"]
        if f.get("description"):
            sect.append("<div class='sub'>Description</div>" + render_text(f["description"]))
        if f.get("reproduction"):
            sect.append("<div class='sub'>Steps to reproduce / PoC</div>" + render_text(f["reproduction"]))
        if f.get("evidence"):
            sect.append("<div class='sub'>Evidence</div>" + render_text(f["evidence"]))
        if f.get("impact"):
            sect.append("<div class='sub'>Impact</div>" + render_text(f["impact"]))
        if f.get("remediation"):
            sect.append("<div class='sub'>Remediation</div>" + render_text(f["remediation"]))
        if f.get("references"):
            refs = "".join(
                f"<li><a href='{html.escape(str(r))}'>{html.escape(str(r))}</a></li>"
                for r in f["references"])
            sect.append("<div class='sub'>References</div><ul>" + refs + "</ul>")
        sect.append("</div>")
        out.append("".join(sect))

    out.append(
        f"<div class='footer'>Generated by SMX · tools/smx_report.py on {today}. "
        f"{classification}. This document is intended solely for the named client and describes "
        f"issues on authorized, in-scope assets.</div>")
    out.append("</div></body></html>")
    return "".join(out)


# ---------------------------------------------------------------------------
# PDF via headless Chrome / Chromium
# ---------------------------------------------------------------------------
def find_chrome() -> str | None:
    for name in ("google-chrome", "google-chrome-stable", "chromium",
                 "chromium-browser", "chrome", "microsoft-edge"):
        p = shutil.which(name)
        if p:
            return p
    return None


def html_to_pdf(html_path: pathlib.Path, pdf_path: pathlib.Path) -> bool:
    chrome = find_chrome()
    if not chrome:
        return False
    url = html_path.resolve().as_uri()
    base = [chrome, "--disable-gpu", "--no-sandbox",
            "--no-pdf-header-footer", f"--print-to-pdf={pdf_path}", url]
    for headless in ("--headless=new", "--headless"):
        try:
            r = subprocess.run([chrome, headless] + base[1:],
                               capture_output=True, timeout=120)
            if r.returncode == 0 and pdf_path.exists():
                return True
        except Exception:
            continue
    return False


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="SMX pentest report generator (HTML + PDF)")
    ap.add_argument("findings", help="findings JSON file (see reports/README.md)")
    ap.add_argument("--out", help="output path stem (default: next to findings file)")
    ap.add_argument("--no-pdf", action="store_true", help="write HTML only")
    args = ap.parse_args(argv)

    src = pathlib.Path(args.findings)
    if not src.is_file():
        print(f"findings file not found: {src}", file=sys.stderr)
        return 1
    try:
        data = json.loads(src.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        print(f"invalid JSON: {e}", file=sys.stderr)
        return 1

    stem = pathlib.Path(args.out) if args.out else src.with_suffix("")
    stem.parent.mkdir(parents=True, exist_ok=True)
    html_path = stem.with_suffix(".html")
    html_path.write_text(build_html(data), encoding="utf-8")
    print(f"HTML : {html_path}")

    if not args.no_pdf:
        pdf_path = stem.with_suffix(".pdf")
        if html_to_pdf(html_path, pdf_path):
            print(f"PDF  : {pdf_path}")
        else:
            print("PDF  : skipped (no Chrome/Chromium found) — open the HTML and print to PDF.",
                  file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
