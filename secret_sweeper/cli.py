from __future__ import annotations

import sys
import time
from enum import Enum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from secret_sweeper.detectors.entropy_detector import EntropyDetector
from secret_sweeper.detectors.regex_detector import RegexDetector
from secret_sweeper.models import SeverityLevel
from secret_sweeper.reporter import (
    filter_by_min_severity,
    render_findings_table,
    render_json,
    render_sarif,
    render_summary,
    scan_with_progress,
)
from secret_sweeper.scanner import iter_scannable_files

app = typer.Typer(
    name="secret-sweeper",
    help="Scan directories for exposed secrets and high-entropy strings.",
    add_completion=False,
    pretty_exceptions_show_locals=False,
)

console = Console(stderr=False)
err_console = Console(stderr=True)


class OutputFormat(str, Enum):
    """Supported output formats for the scan command."""

    rich = "rich"
    json = "json"
    sarif = "sarif"


class MinSeverity(str, Enum):
    """Minimum severity filter options."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@app.command()
def scan(
    path: Annotated[
        Path,
        typer.Argument(
            help="File or directory to scan.",
            exists=True,
            file_okay=True,
            dir_okay=True,
            readable=True,
            resolve_path=True,
        ),
    ] = Path("."),
    exclude: Annotated[
        list[str],
        typer.Option(
            "--exclude",
            "-e",
            help="Glob pattern to exclude (repeatable). E.g. --exclude '*.lock'",
        ),
    ] = [],
    entropy_threshold: Annotated[
        float,
        typer.Option(
            "--entropy-threshold",
            help="Minimum Shannon entropy (bits) to flag a token.",
            min=0.0,
            max=8.0,
        ),
    ] = 4.5,
    min_token_length: Annotated[
        int,
        typer.Option(
            "--min-token-length",
            help="Minimum token length considered for entropy analysis.",
            min=4,
        ),
    ] = 20,
    output_format: Annotated[
        OutputFormat,
        typer.Option(
            "--format",
            "-f",
            help="Output format.",
            case_sensitive=False,
        ),
    ] = OutputFormat.rich,
    no_gitignore: Annotated[
        bool,
        typer.Option(
            "--no-gitignore",
            help="Disable .gitignore-based file filtering.",
        ),
    ] = False,
    severity: Annotated[
        MinSeverity,
        typer.Option(
            "--severity",
            "-s",
            help="Minimum severity level to report.",
            case_sensitive=False,
        ),
    ] = MinSeverity.LOW,
    fail_on_findings: Annotated[
        bool,
        typer.Option(
            "--fail-on-findings",
            help="Exit with code 1 if any findings are reported (CI use).",
        ),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose",
            "-v",
            help="Print each file path as it is scanned.",
        ),
    ] = False,
) -> None:
    """Scan PATH for exposed secrets and high-entropy strings.

    Exits with code 0 when no findings pass the severity filter, or when
    ``--fail-on-findings`` is not set.  Exits with code 1 on findings
    (when ``--fail-on-findings`` is active) or on a fatal error.

    Args:
        path: File or directory to scan.
        exclude: Glob patterns to exclude from scanning.
        entropy_threshold: Shannon entropy cutoff for random-string detection.
        min_token_length: Minimum length a token must have to be entropy-tested.
        output_format: ``rich`` (default), ``json``, or ``sarif``.
        no_gitignore: Skip .gitignore filtering when ``True``.
        severity: Discard findings below this severity level.
        fail_on_findings: Return exit code 1 when findings remain after filtering.
        verbose: Print skipped and scanned file paths to stderr.
    """
    t_start = time.perf_counter()

    detectors = [
        RegexDetector(),
        EntropyDetector(threshold=entropy_threshold, min_token_length=min_token_length),
    ]

    files = list(
        iter_scannable_files(
            path,
            use_gitignore=not no_gitignore,
            extra_excludes=exclude if exclude else None,
        )
    )

    if verbose:
        for f in files:
            err_console.print(f"[dim]scanning[/dim] {f}")

    # Progress bar is suppressed for non-rich formats so stdout stays clean.
    show_progress = output_format is OutputFormat.rich

    findings = scan_with_progress(
        files,
        detectors,
        console,
        show_progress=show_progress,
    )

    min_sev: SeverityLevel = severity.value  # type: ignore[assignment]
    filtered = filter_by_min_severity(findings, min_sev)

    elapsed = time.perf_counter() - t_start

    if output_format is OutputFormat.json:
        console.print_json(render_json(filtered))
    elif output_format is OutputFormat.sarif:
        console.print(render_sarif(filtered, path))
    else:
        render_findings_table(filtered, console)
        render_summary(filtered, elapsed, len(files), console)

    if fail_on_findings and filtered:
        sys.exit(1)
