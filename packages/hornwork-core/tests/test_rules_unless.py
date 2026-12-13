"""Tests for the rule engine's ``unless`` suppressor and SARIF line regions."""

from __future__ import annotations

import json

import pytest

from hornwork_core.findings import Finding, Location, ScanResult
from hornwork_core.report.sarif import render_sarif
from hornwork_core.rules import LoadedRule, Rule, RuleEngine, RuleMatch
from hornwork_core.severity import Severity
from hornwork_core.signals import SignalBundle
from hornwork_core.taxonomy import CategoryInfo, register_categories

register_categories(
    [CategoryInfo("TST1", "test", "test category", "for unit tests", Severity.HIGH)]
)


def _engine(match: dict[str, object]) -> RuleEngine:
    rule = Rule.model_validate(
        {
            "id": "TST1-rule",
            "category": "TST1",
            "title": "t",
            "severity": "high",
            "confidence": "high",
            "match": match,
            "rationale": "r",
            "remediation": "m",
        }
    )
    from pathlib import Path

    return RuleEngine([LoadedRule(rule=rule, target="test", source=Path("x.yaml"))])


def _bundle(*values: str) -> SignalBundle:
    b = SignalBundle(target="test")
    for i, v in enumerate(values):
        b.add("s", v, path="f", detail=f"line {i + 1}")
    return b


def test_unless_suppresses_matching_values_only() -> None:
    engine = _engine({"signal": "s", "pattern": r"\bbypass\b", "unless": r"\bnever bypass\b"})
    findings = engine.evaluate(_bundle("bypass the check", "never bypass the check"))
    assert [f.location.detail for f in findings] == ["line 1"]


def test_unless_applies_per_list_item() -> None:
    engine = _engine({"signal": "s", "pattern": "x", "unless": "safe"})
    bundle = SignalBundle(target="test")
    bundle.add("s", ["x safe", "x bad"], path="f")
    (finding,) = engine.evaluate(bundle)
    assert finding.evidence == "x bad"


def test_unless_requires_a_pattern() -> None:
    with pytest.raises(ValueError, match="only valid together with 'pattern'"):
        RuleMatch.model_validate({"signal": "s", "predicate": "non_empty", "unless": "x"})


def test_unless_must_be_a_valid_regex() -> None:
    with pytest.raises(ValueError, match="invalid 'unless' regex"):
        RuleMatch.model_validate({"signal": "s", "pattern": "x", "unless": "(unclosed"})


def _finding(detail: str | None) -> Finding:
    return Finding(
        id="TST1-rule",
        category="TST1",
        title="t",
        severity=Severity.HIGH,
        confidence="high",
        location=Location(target="t", path="AGENTS.md", detail=detail),
        evidence="e",
        rationale="r",
        remediation="m",
    )


@pytest.mark.parametrize(
    ("detail", "region"),
    [
        ("line 7", {"startLine": 7}),
        ("line 12 (base64-decoded, line 1)", {"startLine": 12}),
        ("hook SessionStart", None),
        (None, None),
        ("line 0", None),
    ],
)
def test_sarif_region_from_line_detail(detail: str | None, region: dict[str, int] | None) -> None:
    result = ScanResult(target="t", target_type="test", findings=[_finding(detail)])
    sarif = json.loads(render_sarif(result))
    physical = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert physical.get("region") == region
