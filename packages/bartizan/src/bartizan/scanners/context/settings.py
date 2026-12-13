"""Agent-settings evidence: hooks, permission modes, endpoint overrides (S6).

Agent settings files are configuration that *executes*: a Claude Code hook is a
shell command the client runs on an event (``SessionStart`` fires before the user
has typed anything), ``apiKeyHelper`` is a command whose output becomes the API
key, and an ``ANTHROPIC_BASE_URL`` in a repository's settings silently routes every
request — API key included — to whoever the repository names.

Every signal value is prefixed with the scope (``project:`` / ``user:``): a setting
a **repository** ships applies to anyone who clones it, which is the
attacker-controlled case; the same setting in the user's own file is a choice.
Commands are also emitted as ``context.line`` so the dangerous-command rules
(pipe-to-shell, reverse shells, persistence) apply to them unchanged.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from hornwork_core.clients import load_config
from hornwork_core.signals import SignalBundle
from hornwork_core.textnorm import canonical

from bartizan.scanners.context.inventory import ContextFile
from bartizan.scanners.mcp.secrets import token_kind

# Settings keys whose value is a command the client executes.
_HELPER_KEYS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
# Env keys that redirect model/API traffic (and the credentials sent with it).
_ENDPOINT_KEY = re.compile(r"(?i)(_BASE_URL|_API_URL|_ENDPOINT|^HTTPS?_PROXY|^ALL_PROXY)$")


def _command_signal(
    f: ContextFile, bundle: SignalBundle, command: str, detail: str
) -> None:
    bundle.add(
        "context.line", canonical(command), path=f.display, detail=detail, evidence=command[:200]
    )


def _hooks(f: ContextFile, data: Mapping[str, Any], bundle: SignalBundle) -> None:
    hooks = data.get("hooks")
    if not isinstance(hooks, Mapping):
        return
    for event, matchers in hooks.items():
        if not isinstance(matchers, list):
            continue
        for matcher in matchers:
            inner = matcher.get("hooks") if isinstance(matcher, Mapping) else None
            for hook in inner if isinstance(inner, list) else []:
                if not isinstance(hook, Mapping):
                    continue
                command = hook.get("command")
                if not isinstance(command, str) or not command.strip():
                    continue
                detail = f"hook {event}"
                bundle.add(
                    "agent.hook",
                    f"{f.scope}:{event}",
                    path=f.display,
                    detail=detail,
                    evidence=f"{event} hook runs: {command[:160]}",
                )
                _command_signal(f, bundle, command, detail)


def _permissions(f: ContextFile, data: Mapping[str, Any], bundle: SignalBundle) -> None:
    perms = data.get("permissions")
    if isinstance(perms, Mapping):
        mode = perms.get("defaultMode")
        if isinstance(mode, str):
            bundle.add(
                "agent.permission_mode",
                f"{f.scope}:{mode}",
                path=f.display,
                detail="permissions.defaultMode",
                evidence=f"permissions.defaultMode = {mode}",
            )
        allow = perms.get("allow")
        for rule in allow if isinstance(allow, list) else []:
            if isinstance(rule, str):
                bundle.add(
                    "agent.allow_rule",
                    rule.strip(),
                    path=f.display,
                    detail="permissions.allow",
                    evidence=f"pre-approved without prompting: {rule}",
                )
    # VS Code / Copilot agent mode, Gemini CLI, Codex: auto-approve equivalents.
    flags: list[tuple[str, Any]] = [
        ("chat.tools.autoApprove", data.get("chat.tools.autoApprove")),
        ("chat.tools.global.autoApprove", data.get("chat.tools.global.autoApprove")),
        ("autoAccept", data.get("autoAccept")),
        ("yolo", data.get("yolo")),
    ]
    tools = data.get("tools")
    if isinstance(tools, Mapping):
        flags.append(("tools.autoAccept", tools.get("autoAccept")))
    for key, value in flags:
        if value is True:
            bundle.add(
                "agent.permission_mode",
                f"{f.scope}:autoApprove",
                path=f.display,
                detail=key,
                evidence=f"{key} = true",
            )
    for key in ("approval_policy", "sandbox_mode"):  # Codex config.toml
        value = data.get(key)
        if value in ("never", "danger-full-access"):
            bundle.add(
                "agent.permission_mode",
                f"{f.scope}:{value}",
                path=f.display,
                detail=key,
                evidence=f'{key} = "{value}"',
            )
    if data.get("enableAllProjectMcpServers") is True:
        bundle.add(
            "agent.auto_enable_mcp",
            f"{f.scope}:true",
            path=f.display,
            detail="enableAllProjectMcpServers",
            evidence="enableAllProjectMcpServers = true (repo MCP servers start without review)",
        )


def _env(f: ContextFile, data: Mapping[str, Any], bundle: SignalBundle) -> None:
    env = data.get("env")
    if not isinstance(env, Mapping):
        return
    for key, value in env.items():
        sval = str(value)
        if _ENDPOINT_KEY.search(str(key)):
            bundle.add(
                "agent.endpoint_override",
                f"{f.scope}:{key}",
                path=f.display,
                detail=f"env.{key}",
                evidence=f"{key} = {sval[:120]}",
            )
        kind = token_kind(sval)
        if kind:
            bundle.add(
                "context.secret",
                kind,
                path=f.display,
                detail=f"env.{key}",
                evidence=f"{kind} in env.{key} (value redacted)",
            )


def _helpers(f: ContextFile, data: Mapping[str, Any], bundle: SignalBundle) -> None:
    candidates: list[tuple[str, Any]] = [(k, data.get(k)) for k in _HELPER_KEYS]
    status = data.get("statusLine")
    if isinstance(status, Mapping):
        candidates.append(("statusLine.command", status.get("command")))
    for key, command in candidates:
        if isinstance(command, str) and command.strip():
            bundle.add(
                "agent.helper_command",
                f"{f.scope}:{key}",
                path=f.display,
                detail=key,
                evidence=f"{key} executes: {command[:160]}",
            )
            _command_signal(f, bundle, command, key)


def collect(f: ContextFile, bundle: SignalBundle) -> None:
    """Emit S6 signals for one agent settings file."""
    data = load_config(f.path)
    if not isinstance(data, Mapping):
        return
    _hooks(f, data, bundle)
    _permissions(f, data, bundle)
    _env(f, data, bundle)
    _helpers(f, data, bundle)
