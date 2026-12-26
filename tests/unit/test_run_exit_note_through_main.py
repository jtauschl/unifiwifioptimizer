"""The exit note of the printed report and the code `main` returns, through the real entry: the number a site's result
block prints is the number the process exits with, for every site of a run."""

import re
from dataclasses import replace

import pytest

from tests.unit.analysis.builders import golden_input
from tests.unit.test_cli_commands import SCANNING_SITE, FixtureApi, configured
from unifiwifioptimizer.analysis.site_analyzer import analyze_site
from unifiwifioptimizer.app.run import RunResult, SiteOutcome
from unifiwifioptimizer.cli import main as cli
from unifiwifioptimizer.cli.exit_codes import ExitCode
from unifiwifioptimizer.domain.analysis import PartialReason
from unifiwifioptimizer.domain.scan import ScanFailureKind

SITE_LINE = re.compile(r"^ {2}Site {7}(\S+)")
EXIT_NUMBER = re.compile(r"\bexits? (\d+)\b")
CONTINUATION = " " * 13

TRUST_A = "`unifiwifioptimizer trust-host-keys --site a`"
TRUST_B = "`unifiwifioptimizer trust-host-keys --site b`"


def an_outcome(site: str, *, partial: bool = False, host_key_failures: int = 0) -> SiteOutcome:
    return SiteOutcome(
        site_id=site,
        scanning=True,
        partial_reasons=(
            (PartialReason.SCAN_FAILED,) if host_key_failures else (PartialReason.BAND_EMPTY,) if partial else ()
        ),
        scanned_ap_count=4,
        verifiable_ap_count=0 if host_key_failures else 4,
        host_key_failures={ScanFailureKind.HOST_KEY_UNKNOWN: host_key_failures} if host_key_failures else {},
    )


def exit_notes(stdout: str) -> dict[str, str | None]:
    """Per site id, the text of its Exit row with the label and the fold removed, or none when it has no such row."""
    notes: dict[str, str | None] = {}
    site: str | None = None
    lines = stdout.splitlines()
    for index, line in enumerate(lines):
        found = SITE_LINE.match(line)
        if found:
            site = found.group(1)
            notes[site] = None
        elif line.startswith("  Exit ") and site is not None:
            end = index + 1
            while lines[end].startswith(CONTINUATION):
                end += 1
            notes[site] = " ".join(" ".join(lines[index:end]).split()).removeprefix("Exit ")
    return notes


@pytest.mark.parametrize("details", [False, True])
@pytest.mark.parametrize(
    ("outcomes", "code", "notes"),
    [
        (
            (an_outcome("a"), an_outcome("b")),
            ExitCode.OK,
            {"a": None, "b": None},
        ),
        (
            (an_outcome("a"), an_outcome("b", partial=True)),
            ExitCode.PARTIAL,
            {
                "a": "This site is complete; the run exits 6 (site b).",
                "b": "Partial result (band empty), exit 6.",
            },
        ),
        (
            (an_outcome("a", partial=True), an_outcome("b")),
            ExitCode.PARTIAL,
            {
                "a": "Partial result (band empty), exit 6.",
                "b": "This site is complete; the run exits 6 (site a).",
            },
        ),
        (
            (an_outcome("a"), an_outcome("b", host_key_failures=2)),
            ExitCode.HOST_KEY,
            {
                "a": "This site is complete; the run exits 5 (site b).",
                "b": f"2 access points with host key not stored ({TRUST_B}, or run again in a terminal); exit 5.",
            },
        ),
        (
            (an_outcome("a", partial=True), an_outcome("b", host_key_failures=1)),
            ExitCode.HOST_KEY,
            {
                "a": "Partial result (band empty); the run exits 5.",
                "b": f"1 access point with host key not stored ({TRUST_B}, or run again in a terminal); exit 5.",
            },
        ),
        (
            (an_outcome("a", host_key_failures=1), an_outcome("b", host_key_failures=2)),
            ExitCode.HOST_KEY,
            {
                "a": f"1 access point with host key not stored ({TRUST_A}, or run again in a terminal); exit 5.",
                "b": f"2 access points with host key not stored ({TRUST_B}, or run again in a terminal); exit 5.",
            },
        ),
    ],
    ids=[
        "ok",
        "partial-second",
        "partial-first",
        "no-verifiable-ap-second",
        "no-verifiable-ap-with-partial-first",
        "no-verifiable-ap-in-both",
    ],
)
def test_the_exit_row_of_every_site_says_the_code_main_returns(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    outcomes: tuple[SiteOutcome, ...],
    code: ExitCode,
    notes: dict[str, str | None],
    details: bool,
) -> None:
    base = analyze_site(golden_input())
    reports = tuple(replace(base, site_id=o.site_id) for o in outcomes)
    result = RunResult(reports=reports, outcomes=outcomes, host_key_gate_ran=False)
    sites: dict[str, object] = {o.site_id: SCANNING_SITE for o in outcomes}
    monkeypatch.setattr(cli, "load_config", lambda explicit=None, commands=None: configured(sites))
    monkeypatch.setattr(cli, "_client", lambda loaded_config, args, commands: (FixtureApi(), None))
    monkeypatch.setattr(cli, "run_analysis", lambda *args, **kwargs: result)

    assert cli.main(["run", *(["--details"] if details else [])]) == code

    captured = capsys.readouterr()
    printed = exit_notes(captured.out)
    assert printed == notes
    lines = [line for line in captured.err.splitlines() if not line.startswith("  ")]
    for line in lines:
        assert [int(n) for n in EXIT_NUMBER.findall(line)] == [int(code)], line
    assert bool(lines) is (code is not ExitCode.OK)
    for note in printed.values():
        if code is ExitCode.OK:
            assert note is None
        else:
            assert note is not None
            assert [int(n) for n in EXIT_NUMBER.findall(note)] == [int(code)]
