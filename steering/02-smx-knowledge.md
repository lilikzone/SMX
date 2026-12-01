---
inclusion: auto
name: smx-knowledge
description: 'Reference knowledge base for mapping and classifying findings — CWE weaknesses (956), OWASP WSTG test cases (133), and MITRE ATT&CK techniques (706). Load when you need to attach a CWE id, an OWASP WSTG test id, or an ATT&CK technique to a finding, pick the right weakness class, cross-reference a test case, or populate the cwe/owasp fields of an SMX report. Also when asked "which CWE is this", "map this to ATT&CK", or "what WSTG test covers this".'
---

# SMX knowledge base — CWE · OWASP WSTG · MITRE ATT&CK

SMX bundles three reference datasets (from the ARTEX knowledge pack) under `knowledge/data/`:

| Dataset | File | Entries | Each entry has |
|---|---|---|---|
| MITRE **CWE** weaknesses | `knowledge/data/cwe.json` | 956 | `id` (CWE-89), `name`, `category`, `status`, `description`, `url` |
| OWASP **WSTG** test cases | `knowledge/data/wstg.json` | 133 | `id` (WSTG-ATHZ-01), `name`, `category`, `description`, `url` |
| MITRE **ATT&CK** techniques | `knowledge/data/attack.json` | 706 | `id` (T1190 / T1001.001), `name`, `category`, `description`, `url` |

Each file is an object with metadata + an `entries` array. **Do not inline these files** — query
them on demand.

## How to look things up

Deterministic query helper (offline, stdlib only):

```bash
python3 tools/kb.py cwe CWE-89                 # exact id
python3 tools/kb.py attack T1190               # exact id
python3 tools/kb.py wstg "object level"        # keyword search in one set
python3 tools/kb.py all sql injection          # keyword search across all three
python3 tools/kb.py cwe "server-side request" --limit 5
```

Or read/grep the JSON directly when you need raw fields.

## When to use it

- **Classifying a finding** — attach the correct `CWE-xxx` and the OWASP WSTG test id; these feed
  the `cwe` and `owasp` fields the report generator (`tools/smx_report.py`) renders.
- **Red-team write-ups** — map a technique to its MITRE ATT&CK id (`Txxxx`) for the deliverable.
- **Methodology coverage** — use WSTG ids to show which test cases were exercised.

Prefer the canonical `id` + `url` from these datasets over inventing references, so findings cite
authoritative sources.

## Licensing (important)

The datasets are **not** under SMX's AGPL-3.0 license — they keep their own terms (see
`knowledge/NOTICE` and `knowledge/licenses/`): MITRE ATT&CK and CWE are reproduced with MITRE's
permission; OWASP WSTG is CC-BY-SA-4.0 (descriptions shortened, ids/names/references unchanged).
Keep the NOTICE and license files when redistributing.
