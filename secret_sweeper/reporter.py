from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

from rich import box
from rich.columns import Columns
from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

from secret_sweeper.detectors.base import Detector
from secret_sweeper.models import Finding, SeverityLevel
from secret_sweeper.scanner import scan_file


# ---------------------------------------------------------------------------
# Severity helpers
# ---------------------------------------------------------------------------

_SEVERITY_RANK: dict[SeverityLevel, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}

_SEVERITY_STYLE: dict[SeverityLevel, str] = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "bold yellow",
    "LOW": "dim",
}


def _severity_text(severity: SeverityLevel) -> Text:
    """Return a styled Rich ``Text`` object for *severity*.

    Args:
        severity: One of the four severity levels.

    Returns:
        A ``rich.text.Text`` instance with the appropriate colour applied.
    """
    return Text(severity, style=_SEVERITY_STYLE[severity])


def filter_by_min_severity(
    findings: list[Finding],
    min_severity: SeverityLevel,
) -> list[Finding]:
    """Discard findings ranked below *min_severity*.

    Args:
        findings: Full list of findings to filter.
        min_severity: Minimum severity to retain.

    Returns:
        Filtered list, preserving original order.
    """
    threshold = _SEVERITY_RANK[min_severity]
    return [f for f in findings if _SEVERITY_RANK[f.severity] >= threshold]


# ---------------------------------------------------------------------------
# Scanning with progress
# ---------------------------------------------------------------------------

def scan_with_progress(
    files: Sequence[Path],
    detectors: list[Detector],
    console: Console,
    *,
    show_progress: bool = True,
) -> list[Finding]:
    """Run *detectors* over *files* and return all findings.

    When *show_progress* is ``True`` a Rich progress bar is rendered to
    *console* while scanning proceeds file-by-file.

    Args:
        files: Ordered sequence of files to scan.
        detectors: Detector instances to apply to each line.
        console: Rich ``Console`` used for progress rendering.
        show_progress: Render a progress bar when ``True``.

    Returns:
        Flat list of all findings, ordered by (file, line_number).
    """
    all_findings: list[Finding] = []

    if not files:
        return all_findings

    if not show_progress:
        for path in files:
            all_findings.extend(scan_file(path, detectors))
        return all_findings

    progress = Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,  # erase bar after completion to keep output clean
    )

    with progress:
        task_id = progress.add_task("[cyan]Scanning…", total=len(files))
        for path in files:
            # Truncate long paths so the bar fits on one line.
            label = path.name if len(str(path)) > 60 else str(path)
            progress.update(task_id, description=f"[cyan]{label}")
            all_findings.extend(scan_file(path, detectors))
            progress.advance(task_id)

    return all_findings


# ---------------------------------------------------------------------------
# Rich table renderer
# ---------------------------------------------------------------------------

def render_findings_table(
    findings: list[Finding],
    console: Console,
    *,
    show_entropy: bool = True,
) -> None:
    """Render *findings* as a Rich table to *console*.

    Columns: Severity, File, Line, Secret Type, and (optionally) Entropy.
    All ``matched_value`` data is shown redacted via ``Finding.redacted_line``.

    Args:
        findings: Findings to display (pre-filtered by caller).
        console: Output target.
        show_entropy: Include the Entropy column when ``True`` and at least
            one finding carries an entropy score.
    """
    if not findings:
        console.print(
            Panel(
                "[bold green]No secrets detected.[/bold green]",
                title="SecretSweeper",
                border_style="green",
            )
        )
        return

    has_entropy = show_entropy and any(f.entropy_score is not None for f in findings)

    table = Table(
        box=box.ROUNDED,
        border_style="bright_black",
        header_style="bold cyan",
        show_lines=True,
        title=f"[bold red]SecretSweeper — {len(findings)} finding(s)[/bold red]",
    )

    table.add_column("Severity", justify="center", min_width=10, no_wrap=True)
    table.add_column("File", overflow="fold")
    table.add_column("Line", justify="right", min_width=4, no_wrap=True)
    table.add_column("Secret Type", min_width=24)
    table.add_column("Detector", min_width=16)
    if has_entropy:
        table.add_column("Entropy", justify="right", min_width=7, no_wrap=True)

    for finding in sorted(findings, key=lambda f: (_SEVERITY_RANK[f.severity] * -1, str(f.file_path), f.line_number)):
        entropy_cell = (
            f"{finding.entropy_score:.3f}" if finding.entropy_score is not None else "—"
        )
        row: list[Text | str] = [
            _severity_text(finding.severity),
            str(finding.file_path),
            str(finding.line_number),
            finding.secret_type,
            finding.detector_name,
        ]
        if has_entropy:
            row.append(entropy_cell)

        table.add_row(*row)

    console.print(table)


# ---------------------------------------------------------------------------
# Summary panel
# ---------------------------------------------------------------------------

def render_summary(
    findings: list[Finding],
    elapsed_seconds: float,
    files_scanned: int,
    console: Console,
) -> None:
    """Print a one-line scan summary panel below the findings table.

    Args:
        findings: All findings after severity filtering.
        elapsed_seconds: Wall-clock time taken for the scan.
        files_scanned: Number of files that were read.
        console: Output target.
    """
    counts: dict[SeverityLevel, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] += 1

    parts = [
        f"[bold]{files_scanned}[/bold] file(s) scanned  •  "
        f"[bold]{len(findings)}[/bold] finding(s)  •  "
        f"{elapsed_seconds:.2f}s",
    ]
    if findings:
        severity_parts = [
            f"[bold white on red] {counts['CRITICAL']} CRITICAL [/bold white on red]",
            f"[bold red] {counts['HIGH']} HIGH [/bold red]",
            f"[bold yellow] {counts['MEDIUM']} MEDIUM [/bold yellow]",
            f"[dim] {counts['LOW']} LOW [/dim]",
        ]
        parts.append("   ".join(severity_parts))

    border = "red" if findings else "green"
    console.print(
        Panel("\n".join(parts), title="Summary", border_style=border, padding=(0, 2))
    )


# ---------------------------------------------------------------------------
# JSON renderer
# ---------------------------------------------------------------------------

def render_json(findings: list[Finding]) -> str:
    """Serialise *findings* to a JSON string.

    All ``Path`` objects are converted to POSIX strings.  Raw
    ``matched_value`` is intentionally excluded; ``redacted_line`` is
    included instead so serialised output never contains live secrets.

    Args:
        findings: Findings to serialise.

    Returns:
        Pretty-printed JSON string (2-space indent).
    """
    records = [
        {
            "file_path": finding.file_path.as_posix(),
            "line_number": finding.line_number,
            "redacted_line": finding.redacted_line,
            "detector_name": finding.detector_name,
            "secret_type": finding.secret_type,
            "severity": finding.severity,
            "entropy_score": finding.entropy_score,
        }
        for finding in findings
    ]
    return json.dumps(records, indent=2)


# ---------------------------------------------------------------------------
# SARIF renderer
# ---------------------------------------------------------------------------

# SARIF severity mapping — SARIF uses "error/warning/note", not our levels.
_SARIF_LEVEL: dict[SeverityLevel, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def render_sarif(findings: list[Finding], root: Path) -> str:
    """Serialise *findings* as a SARIF 2.1.0 JSON string.

    Produces a single-run SARIF document compatible with GitHub Code
    Scanning upload.  File URIs are expressed relative to *root*.

    Args:
        findings: Findings to serialise.
        root: Scan root used to compute relative ``artifactLocation`` URIs.

    Returns:
        JSON string containing a valid SARIF 2.1.0 document.
    """
    # Collect unique rule IDs from secret types.
    rule_ids: dict[str, str] = {}  # secret_type -> rule_id slug
    for f in findings:
        if f.secret_type not in rule_ids:
            slug = f.secret_type.upper().replace(" ", "_")
            rule_ids[f.secret_type] = slug

    rules = [
        {
            "id": slug,
            "name": secret_type,
            "shortDescription": {"text": f"Possible {secret_type} detected."},
            "properties": {"tags": ["security", "secret-detection"]},
        }
        for secret_type, slug in rule_ids.items()
    ]

    results = []
    for finding in findings:
        try:
            rel = finding.file_path.relative_to(root).as_posix()
        except ValueError:
            rel = finding.file_path.as_posix()

        results.append(
            {
                "ruleId": rule_ids[finding.secret_type],
                "level": _SARIF_LEVEL[finding.severity],
                "message": {
                    "text": (
                        f"{finding.secret_type} detected by {finding.detector_name}. "
                        f"Review line {finding.line_number} in {rel}."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": rel,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {"startLine": finding.line_number},
                        }
                    }
                ],
            }
        )

    document = {
        "version": "2.1.0",
        "$schema": (
            "https://raw.githubusercontent.com/oasis-tcs/sarif-spec"
            "/master/Schemata/sarif-schema-2.1.0.json"
        ),
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SecretSweeper",
                        "version": "0.1.0",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2)
