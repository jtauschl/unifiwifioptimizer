"""The stderr progress keeps terminals compact and redirected output safe."""

import io
import os

import pytest

from unifiwifioptimizer.cli.progress import StderrProgress, status_line
from unifiwifioptimizer.domain.scan import ScanFailure, ScanFailureKind
from unifiwifioptimizer.ports.progress import Phase, ScanPosition
from unifiwifioptimizer.report.safe_text import cell_width

RLO = chr(0x202E)
TIMEOUT = ScanFailure(kind=ScanFailureKind.TIMEOUT, detail="slow")


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True

    def fileno(self) -> int:
        return 2


def terminal(monkeypatch: pytest.MonkeyPatch, columns: int) -> tuple[Terminal, StderrProgress]:
    out = Terminal()
    monkeypatch.setattr(os, "get_terminal_size", lambda fd: os.terminal_size((columns, 24)))
    return out, StderrProgress(out, {})


def at(ap_index: int = 0, ap_total: int = 1, pass_index: int = 0) -> ScanPosition:
    return ScanPosition(ap_index, ap_total, pass_index, 3)


def drawn(out: Terminal) -> str:
    """The status line on screen after the last redraw."""
    return out.getvalue().split("\r")[-1].removesuffix("\x1b[K")


@pytest.mark.security("T12")
def test_stderr_progress_sanitizes_names_and_names_the_failure_kind() -> None:
    out = io.StringIO()
    progress = StderrProgress(out, {})
    hostile = "AP-\x1b[2J" + RLO + "1"
    progress.site_started("site\x1b[0m", scanning=True)
    progress.scan_started(hostile, at())
    progress.scan_finished(hostile, TIMEOUT)
    progress.scan_started(hostile, at(pass_index=1))
    progress.scan_finished(
        hostile, ScanFailure(kind=ScanFailureKind.AUTHENTICATION, detail='ssh said "Permission denied"')
    )
    progress.analysis_started("site")
    text = out.getvalue()
    assert "\x1b" not in text and RLO not in text
    safe = "AP-" + chr(0xFFFD) + "1"
    assert text.splitlines() == [
        "  scanning site site...",
        "  a scan takes each radio off-channel briefly; clients on it lose service for that time",
        f"    {safe}: scan failed (scan timed out, pass 1/3)",
        f'    {safe}: scan failed (SSH login refused, pass 2/3): ssh said "Permission denied"',
        "  analyzing site site...",
    ]


def test_a_site_that_does_not_scan_is_not_announced_as_scanned() -> None:
    out = io.StringIO()
    StderrProgress(out, {}).site_started("site", scanning=False)
    assert out.getvalue() == ""


@pytest.mark.security("T12")
@pytest.mark.parametrize(
    ("phase", "subject", "line"),
    [
        (Phase.CONFIG, None, "  reading the configuration..."),
        (Phase.ENVIRONMENT, None, "  checking ssh..."),
        (Phase.READING_SITE, "de\x1b[2J", "  reading site de..."),
        (Phase.HOST_KEYS, None, "  checking host keys..."),
        (Phase.KEYSCAN, "AP" + RLO, "  reading the host key of AP" + chr(0xFFFD) + "..."),
    ],
)
def test_each_phase_is_a_line_with_its_subject_made_safe(phase: Phase, subject: str | None, line: str) -> None:
    out = io.StringIO()
    StderrProgress(out, {}).phase_started(phase, subject)
    assert out.getvalue() == line + "\n"


def test_one_access_point_at_a_time_shows_its_position_and_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    out, progress = terminal(monkeypatch, 80)
    progress.scan_started("AP-1", at(1, 4))
    assert drawn(out) == "  Scanning AP-1 · AP 2 of 4 · pass 1/3"


def test_scans_at_once_are_counted_and_each_finished_one_redraws_the_line(monkeypatch: pytest.MonkeyPatch) -> None:
    out, progress = terminal(monkeypatch, 80)
    for index, name in enumerate(("AP-1", "AP-2", "AP-3", "AP-4")):
        progress.scan_started(name, at(index, 4))
    assert drawn(out) == "  Scanning 4 access points · 0 of 4 done · pass 1/3"
    progress.scan_finished("AP-1", TIMEOUT)
    assert drawn(out) == "  Scanning 4 access points · 1 of 4 done · pass 1/3"
    for name in ("AP-2", "AP-3", "AP-4"):
        progress.scan_finished(name, TIMEOUT)
    assert drawn(out) == "  Scanning 4 access points · 4 of 4 done · pass 1/3", "the pass pause shows every scan done"
    progress.scan_started("AP-1", at(0, 4, pass_index=1))
    assert drawn(out) == "  Scanning AP-1 · AP 1 of 4 · pass 2/3"
    progress.scan_started("AP-2", at(1, 4, pass_index=1))
    assert drawn(out) == "  Scanning 4 access points · 0 of 4 done · pass 2/3", "the next pass starts its own count"


def test_the_parts_leave_the_line_in_order_as_the_terminal_narrows() -> None:
    who, position, scan_pass = "AP-kitchen", " · AP 2 of 4", " · pass 1/3"
    full = f"  Scanning {who}{position}{scan_pass}"

    def at_width(cells: int) -> str:
        return status_line(who, position, scan_pass, cells)

    assert at_width(cell_width(full)) == full
    assert at_width(cell_width(full) - 1) == f"  Scanning {who}{position}"
    assert at_width(cell_width(f"  Scanning {who}{position}") - 1) == f"  Scanning {who}"
    assert at_width(cell_width(f"  Scanning {who}") - 1) == "  Scanning AP-kitche"
    assert at_width(12) == "  Scanning A"
    assert at_width(11) == "  Scanning"
    assert at_width(10) == "  Scanning"
    assert at_width(4) == "  Sc"


def test_a_wide_character_that_would_cross_the_limit_is_left_out_whole() -> None:
    assert status_line("無線", "", "", 14) == "  Scanning 無"
    assert status_line("無線", "", "", 12) == "  Scanning"


def test_the_line_stays_one_column_short_of_the_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    out, progress = terminal(monkeypatch, 40)
    progress.scan_started("AP-\x1b[31m" + RLO + "無" * 70, at())
    line = drawn(out)
    assert cell_width(line) <= 39 and "\x1b" not in line and RLO not in line
    out2, fresh = terminal(monkeypatch, 40)
    fresh.scan_started("x" * 70, at())
    assert cell_width(drawn(out2)) == 39


def test_a_shrink_between_two_redraws_leaves_no_rest_of_the_wider_line(monkeypatch: pytest.MonkeyPatch) -> None:
    out, progress = terminal(monkeypatch, 60)
    progress.scan_started("AP-1", at())
    monkeypatch.setattr(os, "get_terminal_size", lambda fd: os.terminal_size((20, 24)))
    progress.scan_started("AP-2", at())
    text = out.getvalue()
    assert text.endswith("\x1b[K")
    assert "  " * 6 not in text, "no padding of the old width, which would wrap"


def test_finish_ends_an_unfinished_status_line(monkeypatch: pytest.MonkeyPatch) -> None:
    out, progress = terminal(monkeypatch, 60)
    progress.scan_started("AP-1", at())
    progress.finish()
    out.write("error: interrupted\n")
    assert out.getvalue().endswith("\r\x1b[Kerror: interrupted\n")
    progress.finish()
    assert out.getvalue().count("\r") == 2


@pytest.mark.parametrize("environ", [{"TERM": "dumb"}, {}])
def test_only_a_terminal_that_takes_control_sequences_gets_a_status_line(
    monkeypatch: pytest.MonkeyPatch, environ: dict[str, str]
) -> None:
    out = Terminal()
    monkeypatch.setattr(os, "get_terminal_size", lambda fd: os.terminal_size((60, 24)))
    StderrProgress(out, environ).scan_started("AP-1", at())
    assert ("Scanning" in out.getvalue()) is (environ == {})
