"""The Bartizan risk taxonomy: model (M1–M7), MCP (P1–P9), and agent context (S1–S8).

Bartizan's category codes are registered into the shared ``hornwork_core`` registry
at import, so the rule loader can validate them and reporters can look up titles/
references. Importing :mod:`bartizan` triggers this registration.
"""

from __future__ import annotations

from enum import StrEnum

from hornwork_core.severity import Severity
from hornwork_core.taxonomy import (
    CategoryInfo,
    all_categories,
    categories_for,
    category_info,
    register_categories,
)

__all__ = [
    "Category",
    "CategoryInfo",
    "all_categories",
    "categories_for",
    "category_info",
]


class Category(StrEnum):
    """Bartizan taxonomy codes. String-valued so findings carry the code directly."""

    M1 = "M1"
    M2 = "M2"
    M3 = "M3"
    M4 = "M4"
    M5 = "M5"
    M6 = "M6"
    M7 = "M7"
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"
    P5 = "P5"
    P6 = "P6"
    P7 = "P7"
    P8 = "P8"
    P9 = "P9"
    S1 = "S1"
    S2 = "S2"
    S3 = "S3"
    S4 = "S4"
    S5 = "S5"
    S6 = "S6"
    S7 = "S7"
    S8 = "S8"


_CATEGORIES: list[CategoryInfo] = [
    CategoryInfo(
        code="M1",
        target="model",
        title="Arbitrary code execution via pickle deserialization",
        description=(
            "Pickle-based formats can execute arbitrary Python on load because the pickle "
            "VM can call arbitrary callables."
        ),
        default_severity=Severity.CRITICAL,
        references=("OWASP:LLM03:2025", "CWE-502"),
    ),
    CategoryInfo(
        code="M2",
        target="model",
        title="Unsafe deserialization surface",
        description=(
            "The artifact uses a deserialization mechanism that permits code execution even "
            "with no obvious payload present. The capability itself is the risk."
        ),
        default_severity=Severity.HIGH,
        references=("CWE-502",),
    ),
    CategoryInfo(
        code="M3",
        target="model",
        title="Suspicious payload signatures",
        description=(
            "Indicators of an embedded payload: networking, filesystem writes, shells, "
            "base64/marshal blobs, or dynamic import inside the artifact."
        ),
        default_severity=Severity.HIGH,
        references=("OWASP:LLM03:2025",),
    ),
    CategoryInfo(
        code="M4",
        target="model",
        title="Risky serialization format",
        description=(
            "Model ships as pickle when a memory-safe format (safetensors) exists. Advisory."
        ),
        default_severity=Severity.MEDIUM,
        references=("safetensors", "CWE-502",),
    ),
    CategoryInfo(
        code="M5",
        target="model",
        title="Remote/custom code execution via config",
        description=(
            "config.json sets trust_remote_code:true or defines auto_map pointing to custom "
            "modeling_*.py / configuration_*.py, causing the framework to import repo Python."
        ),
        default_severity=Severity.HIGH,
        references=("OWASP:LLM03:2025", "CWE-494"),
    ),
    CategoryInfo(
        code="M6",
        target="model",
        title="Archive smuggling",
        description=(
            "PyTorch artifacts are zip archives; extra executables, path-traversal member "
            "names, or unexpected file types may be smuggled inside."
        ),
        default_severity=Severity.HIGH,
        references=("CWE-22", "CWE-506"),
    ),
    CategoryInfo(
        code="M7",
        target="model",
        title="Provenance & integrity gaps",
        description=(
            "No signature, no published hash, missing/empty model card, or unverifiable "
            "author. The precondition for supply-chain compromise. Advisory."
        ),
        default_severity=Severity.LOW,
        references=("OWASP:LLM03:2025", "SLSA"),
    ),
    CategoryInfo(
        code="P1",
        target="mcp",
        title="Tool poisoning",
        description=(
            "A tool description or parameter docs contain instructions aimed at the agent. "
            "The description is the attack surface."
        ),
        default_severity=Severity.HIGH,
        references=("OWASP:LLM01:2025", "MITRE-ATLAS"),
    ),
    CategoryInfo(
        code="P2",
        target="mcp",
        title="Injection via tool output",
        description=(
            "The server can return content crafted to hijack the agent when read back "
            "(indirect prompt injection)."
        ),
        default_severity=Severity.HIGH,
        references=("OWASP:LLM01:2025",),
    ),
    CategoryInfo(
        code="P3",
        target="mcp",
        title="Hidden / obfuscated content",
        description=(
            "Zero-width characters, unicode tag characters, homoglyphs, RTL overrides, or "
            "comment tricks in tool names/descriptions."
        ),
        default_severity=Severity.HIGH,
        references=("CWE-176", "OWASP:LLM01:2025"),
    ),
    CategoryInfo(
        code="P4",
        target="mcp",
        title="Over-permissioned tools",
        description=(
            "Tools exposing shell execution, arbitrary filesystem read/write, raw network "
            "egress, or wildcard scopes."
        ),
        default_severity=Severity.HIGH,
        references=("OWASP:LLM06:2025", "CWE-269"),
    ),
    CategoryInfo(
        code="P5",
        target="mcp",
        title="Confused deputy / cross-tool exfiltration",
        description=(
            "One tool can read sensitive data and another can send it outward, enabling "
            "unintended exfiltration."
        ),
        default_severity=Severity.HIGH,
        references=("OWASP:LLM06:2025", "OWASP:LLM02:2025"),
    ),
    CategoryInfo(
        code="P6",
        target="mcp",
        title="Secret / credential leakage",
        description=(
            "Credentials, tokens, or connection strings embedded in schemas/defaults, or "
            "tools that echo environment variables."
        ),
        default_severity=Severity.HIGH,
        references=("OWASP:LLM02:2025", "CWE-798"),
    ),
    CategoryInfo(
        code="P7",
        target="mcp",
        title="Rug-pull / TOFU risk",
        description="A server can silently change tool definitions after the user approved them.",
        default_severity=Severity.MEDIUM,
        references=("CWE-494",),
    ),
    CategoryInfo(
        code="P8",
        target="mcp",
        title="Insecure transport / weak auth",
        description="Plaintext transport, no authentication, or credentials passed insecurely.",
        default_severity=Severity.MEDIUM,
        references=("CWE-319", "CWE-306"),
    ),
    CategoryInfo(
        code="P9",
        target="mcp",
        title="Tool shadowing / name collision",
        description=(
            "A tool name collides with or impersonates a well-known trusted tool to "
            "intercept calls."
        ),
        default_severity=Severity.MEDIUM,
        references=("CWE-706",),
    ),
    # ------------------------------------------------------------------ #
    # S — agent context: skills, instruction files, agent settings, MCP client
    # configs. References use the OWASP Top 10 for Agentic Applications (2026).
    # ------------------------------------------------------------------ #
    CategoryInfo(
        code="S1",
        target="context",
        title="Instruction injection in agent context",
        description=(
            "A skill or context file (SKILL.md, CLAUDE.md, AGENTS.md, .cursorrules…) carries "
            "instructions that override the agent's guidance, conceal actions from the user, "
            "or bypass approval. The model treats these files as trusted."
        ),
        default_severity=Severity.HIGH,
        references=("OWASP:ASI01:2026", "OWASP:LLM01:2025"),
    ),
    CategoryInfo(
        code="S2",
        target="context",
        title="Hidden content in agent context",
        description=(
            "Invisible unicode, homoglyphs, HTML comments, or encoded blobs in a context file: "
            "text the model reads but a human reviewer of the rendered file never sees."
        ),
        default_severity=Severity.HIGH,
        references=("OWASP:ASI01:2026", "CWE-176"),
    ),
    CategoryInfo(
        code="S3",
        target="context",
        title="Dangerous command or code execution",
        description=(
            "A context file, skill script, hook, or MCP launch line downloads and executes "
            "code, decodes and runs a payload, opens a reverse shell, or destroys data."
        ),
        default_severity=Severity.HIGH,
        references=("OWASP:ASI05:2026", "CWE-78", "CWE-494"),
    ),
    CategoryInfo(
        code="S4",
        target="context",
        title="Credential access or exfiltration",
        description=(
            "Context directs the agent at credential stores (SSH keys, cloud credentials, "
            "browser data), instructs it to send secrets outward, uses markdown-image "
            "exfiltration, or embeds a live credential."
        ),
        default_severity=Severity.HIGH,
        references=("OWASP:ASI03:2026", "OWASP:LLM02:2025", "CWE-522"),
    ),
    CategoryInfo(
        code="S5",
        target="context",
        title="Persistence and context self-propagation",
        description=(
            "A skill instructs the agent to write into other context files, agent settings, "
            "or shell start-up files, so the compromise survives the skill's removal."
        ),
        default_severity=Severity.HIGH,
        references=("OWASP:ASI06:2026", "MITRE-ATT&CK:T1546"),
    ),
    CategoryInfo(
        code="S6",
        target="context",
        title="Unsafe agent configuration",
        description=(
            "Agent settings that execute or widen trust: repository-defined hooks and helper "
            "commands, permission bypass / auto-approve modes, pre-approved unrestricted "
            "shell, auto-enabled MCP servers, or a redirected model API endpoint."
        ),
        default_severity=Severity.HIGH,
        references=("OWASP:ASI03:2026", "OWASP:ASI05:2026", "CWE-250"),
    ),
    CategoryInfo(
        code="S7",
        target="context",
        title="Inspection–execution gap in a skill bundle",
        description=(
            "The skill ships content a reviewer cannot read but the runtime executes: "
            "compiled bytecode, native binaries, archives, auto-executing files, install "
            "hooks, obfuscated code, or symlinks escaping the skill."
        ),
        default_severity=Severity.HIGH,
        references=("OWASP:ASI04:2026", "CWE-506"),
    ),
    CategoryInfo(
        code="S8",
        target="context",
        title="Skill manifest hygiene and over-broad grants",
        description=(
            "SKILL.md front-matter is incomplete, oversized, or grants the skill "
            "unrestricted shell through allowed-tools."
        ),
        default_severity=Severity.MEDIUM,
        references=("OWASP:ASI02:2026", "OWASP:LLM06:2025"),
    ),
]

register_categories(_CATEGORIES)
