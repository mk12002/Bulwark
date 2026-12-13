"""Capabilities of well-known MCP servers, inferred from how they are launched.

An MCP client config names servers, not tools; the tools are only known by
connecting (Bartizan's job, ``--scan-parts``). But for the servers everyone uses,
*what kind of power they grant* is public knowledge: the reference filesystem
server reads and writes files, the GitHub server ingests issues written by anyone
and can write to private repositories, a browser server fetches attacker-
controllable pages. Recording that lets Keepward find toxic combinations in a plain
``.mcp.json`` with **no network and no server started** — e.g. the GitHub
"untrusted issue → private repo → public PR" flow.

Each inferred tool is labeled ``inferred from MCP server …`` in its description,
so a reader always knows the capability came from the catalog, not a live listing.
Matching is on the launch identity (package / image / URL) first and the server's
configured name second. Contributions are a one-line data change.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from hornwork_core.clients import MCPServerEntry

from keepward.spec.model import Capability, Tool

C = Capability


@dataclass(frozen=True)
class ServerProfile:
    key: str
    pattern: re.Pattern[str]
    capabilities: frozenset[Capability]
    summary: str


def _p(key: str, pattern: str, caps: set[Capability], summary: str) -> ServerProfile:
    return ServerProfile(key, re.compile(pattern, re.IGNORECASE), frozenset(caps), summary)


# Ordered: the first matching profile wins, so put specific patterns first.
PROFILES: tuple[ServerProfile, ...] = (
    _p("filesystem", r"server-filesystem|\bfilesystem\b|mcp-server-fs\b",
       {C.FS_READ, C.FS_WRITE}, "reads and writes files under its root paths"),
    _p("git", r"mcp-server-git\b|server-git\b", {C.FS_READ, C.FS_WRITE},
       "reads and writes a local git repository"),
    _p("github", r"github", {C.NET_IN, C.DB_READ, C.DB_WRITE, C.NET_OUT},
       "ingests issues/PRs written by anyone; reads and writes repositories"),
    _p("gitlab", r"gitlab", {C.NET_IN, C.DB_READ, C.DB_WRITE, C.NET_OUT},
       "ingests issues/MRs written by anyone; reads and writes repositories"),
    _p("browser", r"puppeteer|playwright|browser(base|-use)?|chrome-devtools|selenium",
       {C.BROWSE, C.NET_OUT, C.CODE_EXEC}, "drives a browser: fetches pages, runs page JS"),
    _p("fetch", r"server-fetch|mcp-server-fetch|\bfetch\b|firecrawl|jina",
       {C.BROWSE, C.NET_OUT}, "fetches arbitrary URLs"),
    _p("search", r"brave-search|tavily|exa-mcp|\bexa\b|perplexity|serper|web-search|kagi",
       {C.BROWSE}, "returns web search results (attacker-influenceable content)"),
    _p("email", r"gmail|outlook|\bemail\b|\bimap\b|\bsmtp\b|mailgun|sendgrid|resend",
       {C.NET_IN, C.EMAIL_SEND}, "reads inbound mail and sends mail"),
    _p("chat", r"slack|discord|telegram|teams|whatsapp|imessage|signal-mcp",
       {C.NET_IN, C.NET_OUT}, "reads inbound messages and posts messages"),
    _p("shell", r"desktop-commander|shell|terminal|\bexec\b|commands?-mcp|run-command|ssh-mcp",
       {C.SHELL, C.FS_READ, C.FS_WRITE}, "executes shell commands"),
    _p("code", r"code-interpreter|run-python|e2b|jupyter|python-repl|deno-mcp",
       {C.CODE_EXEC}, "executes code"),
    _p("database", r"postgres|mysql|sqlite|mongo|redis|supabase|neon|bigquery|snowflake|"
       r"clickhouse|duckdb|dynamodb|prisma",
       {C.DB_READ, C.DB_WRITE}, "queries and modifies a database"),
    _p("secrets", r"vault|1password|onepassword|bitwarden|keychain|secrets?-manager|doppler",
       {C.SECRET_READ}, "reads secrets"),
    _p("cloud", r"\baws\b|aws-|gcp|gcloud|azure|kubernetes|k8s|kubectl|terraform|"
       r"cloudflare|vercel|netlify|heroku|docker-mcp|server-docker",
       {C.SECRET_READ, C.DB_READ, C.DB_WRITE, C.DESTRUCTIVE, C.NET_OUT},
       "manages cloud/infrastructure resources"),
    _p("payments", r"stripe|paypal|square|braintree|plaid|wise-mcp",
       {C.FINANCIAL, C.DB_READ}, "moves money / reads financial data"),
    _p("docs", r"notion|confluence|google-?drive|gdrive|sharepoint|onedrive|dropbox|box-mcp|"
       r"jira|linear|asana|trello|airtable|sentry",
       {C.NET_IN, C.DB_READ, C.DB_WRITE}, "reads and edits shared documents/tickets"),
    _p("memory", r"server-memory|\bmemory\b|mem0|knowledge-graph",
       {C.MEMORY_WRITE}, "persists memory across sessions"),
)

_FS_ARG = re.compile(r"^(/|~|[A-Za-z]:[\\/]|\.{1,2}([\\/]|$)|\$HOME|\$\{HOME\}|%USERPROFILE%)")


_LAUNCHERS = frozenset(
    {"npx", "bunx", "pnpx", "uvx", "uv", "pipx", "node", "bun", "deno", "python", "python3",
     "py", "sh", "bash", "zsh", "cmd", "powershell", "pwsh", "docker", "podman", "java"}
)


def _launcher(command: str) -> bool:
    base = re.split(r"[\\/]", command)[-1].lower()
    return base.removesuffix(".exe").removesuffix(".cmd") in _LAUNCHERS


def match_profile(entry: MCPServerEntry) -> ServerProfile | None:
    """Return the catalog profile for a server, by launch identity then by name.

    The launcher binary itself (``npx``, ``bash``, ``docker``…) is not identity:
    ``bash run.sh`` says nothing about the server being a shell server.
    """
    command = entry.command or ""
    parts = [] if _launcher(command) else [command]
    identity = " ".join(filter(None, [*parts, *entry.args, entry.url or ""]))
    for profile in PROFILES:
        if profile.pattern.search(identity):
            return profile
    for profile in PROFILES:
        if profile.pattern.search(entry.name):
            return profile
    return None


def inferred_tool(entry: MCPServerEntry) -> Tool | None:
    """An aggregate :class:`Tool` standing for everything a known server exposes."""
    profile = match_profile(entry)
    if profile is None:
        return None
    scopes = [a for a in entry.args if _FS_ARG.match(a)] if profile.key == "filesystem" else []
    # A filesystem server rooted at / or ~ is a wildcard scope in Keepward's terms.
    scopes = ["*" if s.rstrip("/\\") in {"", "~", "$HOME", "${HOME}", "%USERPROFILE%"}
              or re.fullmatch(r"[A-Za-z]:[\\/]?", s) else s for s in scopes]
    return Tool(
        name=f"{entry.name}:*",
        source=entry.name,
        description=f"inferred from MCP server '{profile.key}': {profile.summary}",
        scopes=scopes,
        capabilities=set(profile.capabilities),
    )
