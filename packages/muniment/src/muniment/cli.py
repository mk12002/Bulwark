"""Muniment CLI — ``muniment scan|components``, ``muniment rules``, ``muniment version``."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer
from hornwork_core.findings import ScanResult
from hornwork_core.logging import configure as configure_logging
from hornwork_core.report.console import err_console
from hornwork_core.severity import parse_severity
from rich.console import Console
from rich.table import Table

from muniment import __version__
from muniment.rules import (
    KNOWN_SIGNALS,
    RuleEngine,
    RuleLoadError,
    load_rules,
    unknown_signals,
    unused_signals,
)

app = typer.Typer(
    name="muniment",
    help="AI-BOM generator for AI systems — inventory + governance (Hornwork suite).",
    no_args_is_help=True,
    add_completion=False,
)
rules_app = typer.Typer(help="Inspect and validate rule packs.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")

_err = err_console()

@app.callback()
def _root(
    verbose: int = typer.Option(
        0,
        "--verbose",
        "-v",
        count=True,
        help="Diagnostics to stderr: -v for progress, -vv for detail. Never touches stdout.",
    ),
) -> None:
    """Configure logging before any subcommand runs."""
    configure_logging(verbose)



def _load_engine() -> RuleEngine:
    try:
        return RuleEngine(load_rules())
    except RuleLoadError as exc:
        _err.print(f"[bold red]Rule load error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc


def _emit(result: ScanResult, fmt: str, *, quiet: bool = False) -> None:
    fmt = fmt.lower()
    if fmt == "cyclonedx":
        typer.echo(json.dumps(result.meta.get("cyclonedx", {}), indent=2, ensure_ascii=True))
        return
    if fmt == "spdx":
        from muniment.bom.model import AIBOM
        from muniment.bom.spdx import render_spdx

        typer.echo(render_spdx(AIBOM.model_validate(result.meta["aibom"])))
        return
    if fmt == "vex":
        from muniment.bom.vex import render_vex

        typer.echo(render_vex(result))
        return
    if fmt in ("md", "markdown"):
        from muniment.bom.model import AIBOM
        from muniment.govern import render_governance_md

        bom = AIBOM.model_validate(result.meta["aibom"])
        typer.echo(render_governance_md(result.findings, bom))
        return
    from hornwork_core.report import render_report

    try:
        output = render_report(result, fmt, quiet=quiet)
    except ValueError as exc:
        _err.print(f"[bold red]{exc}[/bold red] (try cyclonedx|json|html|sarif|md|terminal)")
        raise typer.Exit(code=2) from exc
    if output:
        typer.echo(output)


def _finish(result: ScanResult, fail_on: str) -> None:
    try:
        threshold = parse_severity(fail_on)
    except ValueError as exc:
        _err.print(f"[bold red]{exc}[/bold red]")
        raise typer.Exit(code=2) from exc
    raise typer.Exit(code=result.exit_code(threshold))


@app.command("scan")
def scan(
    project: Path = typer.Argument(..., help="Path to an AI project directory."),
    fmt: str = typer.Option(
        "terminal", "--format", "-f", help="terminal|cyclonedx|spdx|vex|json|html|sarif|md"
    ),
    fail_on: str = typer.Option("high", "--fail-on", help="Exit non-zero at/above this severity."),
    scan_risk: bool = typer.Option(
        False, "--scan-risk", help="Run Bartizan/Keepward on discovered parts."
    ),
    govern: bool = typer.Option(False, "--govern", help="Add NIST AI RMF mapping + risk register."),
    offline: bool = typer.Option(
        True, "--offline/--online", help="Use the OSV API for vulns when --online."
    ),
    ai: bool = typer.Option(False, "--ai", help="Enable optional AI enrichment (off by default)."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Compact one-line-per-finding output."),
) -> None:
    """Inventory an AI project into an AI-BOM with provenance, licenses, and risk."""
    from muniment.scanner import MunimentScanner

    scanner = MunimentScanner(_load_engine(), offline=offline, scan_risk=scan_risk, govern=govern)
    result = scanner.scan(str(project))
    result = _enrich(result, ai)
    _emit(result, fmt, quiet=quiet)
    _finish(result, fail_on)


def _enrich(result: ScanResult, ai_flag: bool) -> ScanResult:
    if not ai_flag:
        return result
    from hornwork_core.ai.enrich import run_enrichment

    from muniment.config import load_settings

    outcome = run_enrichment(result, load_settings().ai, ai_flag=True)
    for note in outcome.notes:
        _err.print(f"[dim]ai: {note}[/dim]")
    return outcome.result


@app.command("components")
def components(
    project: Path = typer.Argument(..., help="Path to an AI project directory."),
) -> None:
    """List the discovered components (debug discoverers)."""
    from muniment.discover import DiscoveryContext, discover_project
    from muniment.resolve import licenses

    ctx = DiscoveryContext.build(project)
    bom = discover_project(project)
    licenses.resolve(bom, ctx)
    console = Console()
    table = Table(title=f"Components — {bom.project}")
    table.add_column("Type", no_wrap=True)
    table.add_column("Name")
    table.add_column("Version", no_wrap=True)
    table.add_column("License", no_wrap=True)
    table.add_column("Pinned", no_wrap=True)
    for c in bom.components:
        table.add_row(
            c.type.value,
            c.name,
            c.provenance.version or "-",
            c.license.id or c.license.risk,
            "yes" if c.provenance.pinned else "no",
        )
    console.print(table)
    console.print(f"[dim]{len(bom.components)} component(s): {bom.type_counts()}[/dim]")


@app.command("diff")
def diff(
    old: Path = typer.Argument(..., help="Earlier AI project directory (the baseline)."),
    new: Path = typer.Argument(..., help="Current AI project directory."),
) -> None:
    """Show AI-BOM drift (added/removed/changed components) between two project versions."""
    from muniment.bom.diff import diff_boms
    from muniment.bom.model import AIBOM
    from muniment.discover import DiscoveryContext, discover_project
    from muniment.resolve import licenses

    def _bom(path: Path) -> AIBOM:
        bom = discover_project(path)
        licenses.resolve(bom, DiscoveryContext.build(path))
        return bom

    result = diff_boms(_bom(old), _bom(new))
    Console().print(result.render())
    raise typer.Exit(code=1 if result.has_changes else 0)


@rules_app.command("list")
def rules_list() -> None:
    engine = _load_engine()
    console = Console()
    table = Table(title="Muniment rule packs")
    table.add_column("Rule id", no_wrap=True)
    table.add_column("Cat", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Title")
    for lr in engine.rules:
        table.add_row(lr.rule.id, lr.rule.category, lr.rule.severity.value, lr.rule.title)
    console.print(table)
    console.print(f"[dim]{len(engine.rules)} rule(s) loaded.[/dim]")


@rules_app.command("lint")
def rules_lint() -> None:
    """Validate every rule pack: schema, categories, and signal names."""
    console = Console()
    try:
        rules = load_rules()
    except RuleLoadError as exc:
        _err.print(f"[bold red]Invalid rule pack:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    broken = unknown_signals(rules, set(KNOWN_SIGNALS))
    if broken:
        _err.print("[bold red]Rules match on signals no analyzer emits:[/bold red]")
        for rule_id, signal in broken:
            _err.print(f"  {rule_id}: signal {signal!r} is never produced")
        raise typer.Exit(code=1)

    console.print(f"[green]OK[/green] — {len(rules)} rule(s) validated.")
    dead = unused_signals(rules, set(KNOWN_SIGNALS))
    if dead:
        console.print(
            f"[dim]note: {len(dead)} declared signal(s) unused by any rule: "
            f"{', '.join(dead)}[/dim]"
        )


@app.command("version")
def version() -> None:
    import platform

    try:
        n = len(load_rules())
    except RuleLoadError:
        n = 0
    typer.echo(f"muniment {__version__} (python {platform.python_version()}, {n} rules loaded)")


def main() -> None:
    app()


if __name__ == "__main__":
    sys.exit(app())  # pragma: no cover
