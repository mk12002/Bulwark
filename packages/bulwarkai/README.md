# bulwark (meta-CLI)

One command over the whole [Bulwark](../../README.md) suite — *Bartizan scans the parts, Keepward audits
the assembly, Muniment records it all.*

```bash
pip install bulwarkai                # pulls in bartizan + keepward + muniment
                                         # (from a checkout: pip install -r requirements.txt)

bulwark scan                             # audit every AI agent client on THIS machine

bulwark bartizan  scan model hf:org/name  # the tools, verbatim, as subcommands
bulwark keepward   audit agent.yaml --recommend
bulwark muniment scan ./project --format spdx

bulwark scan ./project                   # the whole suite in one shot:
                                         #   inventory + Bartizan/Keepward risk inline + governance
bulwark hook model a.bin b.pt           # pre-commit entry point: any number of files, one exit code
bulwark version
```

**`bulwark scan` with no project is the machine audit.** It finds every agent client's user-level
configuration — Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex, Zed, Cline,
Continue — and runs Bartizan's context scanner over the MCP configs, hooks and permission settings,
skills, slash commands, sub-agents and context files, plus Keepward over every MCP config to find toxic
flows between servers. Statically: no server is started and nothing is executed.

`bulwark <tool> ...` mounts each tool's own CLI unchanged — every flag behaves identically to the
standalone `bartizan` / `keepward` / `muniment` commands. `bulwark scan <project>` is the aggregator path:
it runs `muniment scan --scan-risk --govern`, so you get a CycloneDX/SPDX AI-BOM with Bartizan's model/MCP
findings and Keepward's assembly findings folded in, mapped to NIST AI RMF and the EU AI Act — the suite's
thesis in a single invocation.

Deterministic-first and defensive-only, like every tool it wraps. See the repo-root
[`README`](../../README.md) and [`BULWARK.md`](../../BULWARK.md).
