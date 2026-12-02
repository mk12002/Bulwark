"""Import a CrewAI project (``config/agents.yaml`` + ``crew.py``) into an AgentSpec.

In a real CrewAI project the YAML declares each agent's role, goal and backstory, but
the **tools** are attached in Python::

    @agent
    def researcher(self) -> Agent:
        return Agent(config=self.agents_config["researcher"],
                     tools=[SerperDevTool(), ScrapeWebsiteTool()])

Reading only the YAML therefore saw zero tools in every project of the official
``crewAI-examples`` repository (found by the live proof run, docs/PROOF.md). The
importer now also reads the sibling ``crew.py`` **statically** — ``ast.parse`` only;
the file is never imported or executed — and attaches each ``Agent(...)``'s tools to
the YAML agent its ``config=`` refers to. Well-known ``crewai_tools`` classes get a
description the capability lexicon understands; any other class is described by its
split name.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from keepward.importers.base import ImportError_, register
from keepward.spec.model import AgentSpec, Tool

_MAX_CODE_BYTES = 1024 * 1024

# Descriptions use words the capability lexicon classifies (browse, read file, ...).
_KNOWN_TOOLS: dict[str, str] = {
    "SerperDevTool": "web search: browse search results from the internet",
    "WebsiteSearchTool": "web search over a website; browse pages",
    "EXASearchTool": "web search: browse the internet",
    "BraveSearchTool": "web search: browse the internet",
    "TavilySearchTool": "web search: browse the internet",
    "ScrapeWebsiteTool": "scrape and browse an arbitrary website URL",
    "ScrapeElementFromWebsiteTool": "scrape and browse an arbitrary website URL",
    "SeleniumScrapingTool": "browser automation: scrape and browse web pages",
    "FirecrawlScrapeWebsiteTool": "scrape and browse an arbitrary website URL",
    "SpiderTool": "crawl and browse websites",
    "FileReadTool": "read file contents from disk",
    "DirectoryReadTool": "list files and read file paths in a directory",
    "DirectorySearchTool": "read files in a directory and search them",
    "TXTSearchTool": "read file contents (txt) and search them",
    "PDFSearchTool": "read file contents (pdf) and search them",
    "CSVSearchTool": "read file contents (csv) and search them",
    "JSONSearchTool": "read file contents (json) and search them",
    "DOCXSearchTool": "read file contents (docx) and search them",
    "MDXSearchTool": "read file contents (mdx) and search them",
    "XMLSearchTool": "read file contents (xml) and search them",
    "FileWriterTool": "write file to disk",
    "CodeInterpreterTool": "execute code in a code interpreter",
    "CodeDocsSearchTool": "web search over code documentation; browse pages",
    "GithubSearchTool": "web search over GitHub repositories; browse issues written by anyone",
    "YoutubeVideoSearchTool": "web search over videos; browse",
    "NL2SQLTool": "query a database (db read)",
    "PGSearchTool": "query a database (db read)",
    "MySQLSearchTool": "query a database (db read)",
}


def _is_agent(v: Any) -> bool:
    return isinstance(v, dict) and "role" in v and "goal" in v


def detect(path: Path, data: Any) -> bool:
    if isinstance(data, dict):
        if isinstance(data.get("agents"), (dict | list)):
            return True
        return any(_is_agent(v) for v in data.values())
    return False


def _agents(data: dict) -> list[tuple[str, dict]]:
    agents = data.get("agents")
    if isinstance(agents, dict):
        return [(str(k), v) for k, v in agents.items() if isinstance(v, dict)]
    if isinstance(agents, list):
        return [(str(v.get("name", i)), v) for i, v in enumerate(agents) if isinstance(v, dict)]
    return [(str(k), v) for k, v in data.items() if _is_agent(v)]


def _split_camel(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name).replace("_", " ")


def _call_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _config_key(call: ast.Call) -> str | None:
    """``config=self.agents_config['key']`` → ``'key'``."""
    for kw in call.keywords:
        if kw.arg == "config" and isinstance(kw.value, ast.Subscript):
            sl = kw.value.slice
            if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                return sl.value
    return None


def tools_from_code(source: str) -> dict[str, list[str]]:
    """Map each YAML agent key (or ``"*"`` if unkeyed) to the tool classes it is given."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}
    found: dict[str, list[str]] = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and _call_name(node) == "Agent"):
            continue
        key = _config_key(node) or "*"
        for kw in node.keywords:
            if kw.arg == "tools" and isinstance(kw.value, ast.List | ast.Tuple):
                for elt in kw.value.elts:
                    name = _call_name(elt)
                    if name:
                        found.setdefault(key, []).append(name)
    return found


def _crew_sources(path: Path) -> list[Path]:
    """The Python files a CrewAI project attaches tools in (``config/..`` → package dir)."""
    pkg = path.parent.parent if path.parent.name == "config" else path.parent
    out = [pkg / "crew.py"] if (pkg / "crew.py").is_file() else []
    out += sorted(p for p in pkg.glob("*.py") if p.name != "crew.py")
    return out


def _code_tools(path: Path) -> dict[str, list[str]]:
    merged: dict[str, list[str]] = {}
    for src in _crew_sources(path):
        try:
            text = src.read_bytes()[:_MAX_CODE_BYTES].decode("utf-8", errors="replace")
        except OSError:
            continue
        if "Agent" not in text:
            continue
        for key, names in tools_from_code(text).items():
            merged.setdefault(key, []).extend(names)
    return merged


def _tool(name: str, owner: str) -> Tool:
    desc = _KNOWN_TOOLS.get(name, _split_camel(name.removesuffix("Tool")) or name)
    return Tool(name=name, source=f"crewai:{owner}", description=desc)


def load(path: Path, data: Any) -> AgentSpec:
    if not isinstance(data, dict):
        raise ImportError_(f"{path}: not a CrewAI config")
    agents = _agents(data)
    code_tools = _code_tools(path)
    tools: list[Tool] = []
    seen: set[str] = set()
    prompts: list[str] = []
    delegates = False
    for key, a in agents:
        for t in a.get("tools", []) or []:
            name = t if isinstance(t, str) else (t.get("name") if isinstance(t, dict) else None)
            if name:
                desc = t.get("description") if isinstance(t, dict) else name.replace("_", " ")
                tools.append(Tool(name=str(name), description=desc))
                seen.add(str(name))
        for name in code_tools.get(key, []):
            if name not in seen:
                tools.append(_tool(name, key))
                seen.add(name)
        role = a.get("role", "")
        goal = a.get("goal", "")
        backstory = a.get("backstory", "")
        prompts.append(f"{role}. {goal} {backstory}".strip())
        if a.get("allow_delegation"):
            delegates = True
    for name in code_tools.get("*", []):  # Agent(...) built without a YAML config key
        if name not in seen:
            tools.append(_tool(name, "inline"))
            seen.add(name)
    return AgentSpec(
        name=path.stem,
        system_prompt="\n".join(p for p in prompts if p) or None,
        tools=tools,
        autonomy="autonomous" if delegates else "assisted",
    )


register("crewai", detect, load)
