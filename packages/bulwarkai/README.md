# 🛡️ Bulwark — security for the AI agent supply chain

**Your AI agent runs code you never read. Bulwark reads it first.**

Models · MCP servers · agent skills · `CLAUDE.md` / `AGENTS.md` · hooks · agent configs ·
whole AI projects — scanned **statically** (nothing is loaded, launched, or executed), fully
offline, no account or AI required.

```bash
pip install bulwarkai

bulwark scan               # audit every AI agent client on this machine
bulwark scan ./project     # the whole suite on a project
```

![Bulwark at a glance](https://raw.githubusercontent.com/mk12002/Bulwark/main/docs/assets/blog/architecture.png)

## What one install gives you

| Command | What it answers |
| --- | --- |
| `bulwark scan` | Every agent client on your machine — Claude Code/Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex, Zed, Cline, Continue: MCP configs, hooks, permission modes, skills, instruction files |
| `bulwark context .` | Are this repo's skills / `CLAUDE.md` / hooks / MCP configs safe? (injection, hidden unicode, credential theft, persistence, unsafe settings) |
| `bulwark model hf:org/name@rev` | Does this model execute code when loaded? (pickle opcodes, evasions, disguised files) |
| `bulwark mcp "python server.py"` | Is this MCP server poisoned or over-permissioned? (lists tools, never calls one) |
| `bulwark audit .mcp.json` | Does the assembled agent have too much power? Toxic flows, missing gates — and `--recommend` rewrites it to least privilege |
| `bulwark bom .` | AI Bill of Materials — CycloneDX 1.5 / SPDX 2.3, live OSV vulnerabilities, NIST AI RMF + EU AI Act mapping |
| `bulwark lock --verify` | Fail CI if a reviewed skill, setting, or MCP server silently changed |

All of it outputs terminal, JSON, HTML, or **SARIF** for GitHub code scanning, and gates CI with
`--fail-on high`. The three tools also install individually: `pip install bartizan` (the parts),
`keepward` (the assembly), `muniment` (the system).

## Proven on real attacks

18 / 18 reproducible proofs on live inputs, each with a screenshot of the real run
([full report](https://github.com/mk12002/Bulwark/blob/main/docs/PROOF.md)):

- **Real malicious Hugging Face models** — CRITICAL on both; on the real payloads Bulwark caught
  3/3 where picklescan and modelscan caught 2/3 and fickling 1/3, with 0 false alarms.
- **The published MCP tool-poisoning attack** — flagged on all three of its tells.
- **Anthropic's skills repo + GitHub's awesome-copilot** (2,000+ files) — low noise, every finding reviewed.
- **Payloads built to create a file if executed** — 0 files created. It never runs what it scans.
- **AI-BOM of a real project** — 0 errors against the official CycloneDX and SPDX schemas.

![Real malicious models caught](https://raw.githubusercontent.com/mk12002/Bulwark/main/docs/proof/png/p03.png)

## Links

- **GitHub:** https://github.com/mk12002/Bulwark — ⭐ if it's useful
- **Docs:** https://mk12002.github.io/Bulwark/
- **Proof report:** https://github.com/mk12002/Bulwark/blob/main/docs/PROOF.md
- **Changelog:** https://github.com/mk12002/Bulwark/blob/main/CHANGELOG.md

Apache-2.0 · Python 3.11+ · defensive-only: Bulwark detects and reports; it never weaponizes.
