"""MCP server discovery: client configs of every agent client → mcp-server components.

Parsing is delegated to :mod:`hornwork_core.clients`, which understands every
dialect: ``mcpServers`` (Claude Desktop/Code, Cursor, Windsurf, Gemini, Cline),
``servers`` (VS Code ``.vscode/mcp.json``), ``context_servers`` (Zed),
``mcp_servers`` (Codex ``config.toml``), and ``projects.*.mcpServers``.
"""

from __future__ import annotations

from pathlib import Path

from hornwork_core.clients import classify_project_file, read_mcp_servers

from muniment.bom.model import Component, ComponentType, Provenance
from muniment.discover.base import DiscoveryContext, register


def _is_candidate(path: Path, rel: str) -> bool:
    lname = path.name.lower()
    if classify_project_file(Path(rel)) in {"mcp_config", "agent_settings"}:
        return True
    # Historical heuristic: any *mcp*.json (e.g. "my_mcp_servers.json").
    return ("mcp" in lname and lname.endswith(".json")) or "claude_desktop_config" in lname


def discover(ctx: DiscoveryContext) -> list[Component]:
    out: list[Component] = []
    for path in ctx.by_suffix(".json", ".toml", ".jsonc"):
        rel = ctx.rel(path)
        if not _is_candidate(path, rel):
            continue
        for entry in read_mcp_servers(path):
            out.append(
                Component(
                    key=f"mcp-server:{entry.name}",
                    type=ComponentType.MCP_SERVER,
                    name=entry.name,
                    location=rel,
                    provenance=Provenance(source=entry.command or entry.url or "unknown"),
                    metadata={
                        "command": entry.command,
                        "args": entry.args or None,
                        "url": entry.url,
                        "transport": entry.transport,
                        "has_env": bool(entry.env),
                        "disabled": entry.disabled or None,
                    },
                )
            )
    return out


register("mcp", discover)
