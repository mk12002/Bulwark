"""CrewAI tools live in crew.py, not agents.yaml (found by the live proof run)."""

from __future__ import annotations

from pathlib import Path

from keepward.importers import import_agent
from keepward.importers.crewai import tools_from_code
from keepward.spec.model import Capability

CREW_PY = '''
from crewai import Agent
from crewai_tools import ScrapeWebsiteTool, WebsiteSearchTool, FileReadTool
from tools.calculator_tool import CalculatorTool

class Crew:
    @agent
    def analyst(self) -> Agent:
        return Agent(config=self.agents_config["financial_analyst"],
                     tools=[ScrapeWebsiteTool(), WebsiteSearchTool(), CalculatorTool()])

    @agent
    def reader(self) -> Agent:
        return Agent(config=self.agents_config["reader"], tools=[FileReadTool()])
'''

AGENTS_YAML = """
financial_analyst:
  role: Analyst
  goal: Analyse filings
  backstory: Senior analyst
reader:
  role: Reader
  goal: Read reports
  backstory: Careful reader
"""


def test_tools_from_code_maps_tools_to_yaml_keys() -> None:
    found = tools_from_code(CREW_PY)
    expected = ["ScrapeWebsiteTool", "WebsiteSearchTool", "CalculatorTool"]
    assert found["financial_analyst"] == expected
    assert found["reader"] == ["FileReadTool"]


def test_unparseable_code_yields_nothing() -> None:
    assert tools_from_code("def broken(:\n") == {}


def test_real_layout_import_sees_code_attached_tools(tmp_path: Path) -> None:
    pkg = tmp_path / "src" / "stock"
    (pkg / "config").mkdir(parents=True)
    (pkg / "config" / "agents.yaml").write_text(AGENTS_YAML, encoding="utf-8")
    (pkg / "crew.py").write_text(CREW_PY, encoding="utf-8")
    spec, importer = import_agent(pkg / "config" / "agents.yaml")
    assert importer == "crewai"
    by_name = {t.name: t for t in spec.tools}
    expected = {"ScrapeWebsiteTool", "WebsiteSearchTool", "CalculatorTool", "FileReadTool"}
    assert set(by_name) == expected
    assert Capability.BROWSE in by_name["WebsiteSearchTool"].capabilities
    assert Capability.FS_READ in by_name["FileReadTool"].capabilities
