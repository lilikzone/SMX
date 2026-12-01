# Credits & attribution

**SMX** is a combined distribution. It does not claim original authorship of the upstream skill
content; it merges, re-packages for Kiro, and adds an orchestrator, a self-contained steering
generator, an installer, and an HTML/PDF report generator.

## Upstream sources

### Claude-BugHunter — 85 skills
- Author: **Sachin Sharma** ([elementalsouls](https://github.com/elementalsouls))
- Repo: https://github.com/elementalsouls/Claude-BugHunter
- License: **MIT** (code) + **CC BY 4.0** (skill content, wordlists, rubrics, docs)
- Used here: all `skills/` except the 12 listed below, plus the `cbh` CLI (`cbh/`, `scripts/cbh.py`),
  the deterministic `engine/`, and the disclosed-report pattern libraries (`docs/disclosed-reports/`).
- CC BY 4.0 requires attribution: *Sachin Sharma / Claude-BugHunter*, linking back to the repo above.

### ARTEX — 12 skills
- Author: **BaaRai** ([BaaRai](https://github.com/BaaRai))
- Repo: https://github.com/BaaRai/ARTEX
- License: **GNU AGPL-3.0**
- Used here: the skills `api-recon`, `api-security`, `bbot-recon`, `codeaudit`, `edr-bypass-re`,
  `ghidra`, `patch-diff`, `php2shell`, `playwright-cli`, `rea`, `scopesentry`,
  `third-party-code-review`.

## License of this combined work

Because SMX incorporates AGPL-3.0 content from ARTEX, **the combined distribution is licensed
under the GNU AGPL-3.0** (see [`LICENSE`](LICENSE)). The Claude-BugHunter MIT/CC BY 4.0 components
remain available under their original terms; this file and the per-skill source tags preserve that
attribution. If you redistribute SMX or run it as a network service, comply with AGPL-3.0: keep the
license and these notices, and make the corresponding source available.

The SMX-original files (`tools/gen_steering.py`, `tools/smx_report.py`, `tools/kb.py`,
`steering/00-smx-*.md`, `steering/01-smx-*.md`, installers, docs) are offered under AGPL-3.0 as
part of this combined work.

## Knowledge pack (separate licensing — NOT AGPL-3.0)

`knowledge/data/` (CWE, OWASP WSTG, MITRE ATT&CK), vendored from ARTEX, is distributed under the
sources' own terms, **not** AGPL-3.0. See [`knowledge/NOTICE`](knowledge/NOTICE) and
`knowledge/licenses/`:

- **MITRE ATT&CK** — © The MITRE Corporation, reproduced with permission (`knowledge/licenses/ATTACK-LICENSE.txt`).
- **MITRE CWE** — © The MITRE Corporation, reproduced with permission (`knowledge/licenses/CWE-TERMS.txt`).
- **OWASP WSTG** — © OWASP Foundation, CC-BY-SA-4.0; descriptions shortened, ids/names/references unchanged (`knowledge/licenses/WSTG-LICENSE.txt`).

Keep the NOTICE and license files when redistributing.
