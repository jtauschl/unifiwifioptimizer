"""The result block of both text reports: what the first view holds, where the block stands, which note tops it, and how
its rows continue. Positions are counted in lines of the rendered report and widths in terminal cells."""

import re
from dataclasses import replace
from itertools import permutations
from pathlib import Path
from typing import NamedTuple

import pytest

from tests.unit.analysis.builders import golden_input
from tests.unit.printed import PLAIN_STATUS, PLAIN_STEPS, partial_status
from unifiwifioptimizer.analysis.deferral import apply_deferrals
from unifiwifioptimizer.analysis.site_analyzer import analyze_site
from unifiwifioptimizer.domain.analysis import ChannelPlanMethod
from unifiwifioptimizer.domain.models import Band
from unifiwifioptimizer.domain.report import (
    BandChannelPlan,
    ChannelAssignment,
    ChannelPlanStatus,
    CheckStatus,
    ExtendedChannelPlan,
    Finding,
    Severity,
    SiteReport,
)
from unifiwifioptimizer.domain.run_status import RunVerdict, SiteStatus
from unifiwifioptimizer.domain.scan import NoScanConfigured, ScanFailureKind
from unifiwifioptimizer.report.safe_text import cell_width
from unifiwifioptimizer.report.text import (
    EVIDENCE_HINT,
    RULE,
    SENTENCE_MAX,
    TOP_NOTE_LINES,
    WIDTH,
    Row,
    _Note,
    _result_block,
    _result_sentences,
    _summary_findings,
    _top_note,
    name,
    render_overview,
    render_report,
)

GOLDEN_DIR = Path(__file__).parents[2] / "fixtures" / "golden"
FIRST_VIEW_LINES = 24
# `  ` + a label padded to 10 cells + a blank: where the value of a header row starts.
VALUE_COLUMN = 13
PARTIAL_EXIT = 6
HOST_KEY_EXIT = 5
RERUN = "After applying changes, run the tool again."
NO_CHANGE_OVERVIEW = "No changes recommended in the available data; see Data quality."
NO_CHANGE_DETAILS = "No changes recommended in the available data."
# The most severe first; the order a person ranks notes by, stated here and not read back from the renderer.
SEVERITY_RANK = (Severity.ERROR, Severity.WARNING, Severity.ADVISORY, Severity.INFO)
MARK = {Severity.ERROR: "✗", Severity.WARNING: "*", Severity.ADVISORY: "!", Severity.INFO: "·"}
# 205 words of four cells and 204 blanks: exactly the longest sentence the sanitizer lets through.
LONG_MESSAGE = " ".join(f"w{index:03d}" for index in range(205))
LONG_NOTE = f"✗ s: {LONG_MESSAGE}"
WIDE = "広" * 30


class Golden(NamedTuple):
    file: str
    extended: bool
    details: bool


GOLDENS = [
    pytest.param(Golden("run_overview.txt", False, False), id="default"),
    pytest.param(Golden("run_overview_extended.txt", True, False), id="extended"),
    pytest.param(Golden("run_default.txt", False, True), id="details"),
]
BOTH_REPORTS = [pytest.param(False, id="overview"), pytest.param(True, id="details")]


def golden_report(golden: Golden) -> SiteReport:
    return analyze_site(replace(golden_input(), extended=golden.extended))


def render(
    report: SiteReport, *, details: bool, status: SiteStatus, exit_code: int, width: int | None = WIDTH
) -> list[str]:
    renderer = render_report if details else render_overview
    return renderer(report, width, steps=PLAIN_STEPS, status=status, exit_code=exit_code).splitlines()


def counts_sentence(report: SiteReport) -> str:
    return (
        f"{report.actionable_changes} pending setting change(s) ({report.pending_tx_changes} transmit power) and "
        f"{report.failed_checks} failed WLAN check(s)."
    )


def row_lines(lines: list[str], label: str) -> list[str]:
    """The lines of one header row: its first line and the continuations under its value column."""
    start = next(index for index, line in enumerate(lines) if line.startswith(f"  {label:<10} "))
    end = start + 1
    while lines[end].startswith(" " * VALUE_COLUMN):
        end += 1
    return lines[start:end]


def row_value(lines: list[str], label: str) -> str:
    """The text of a header row with its folds joined back into one line."""
    first, *rest = row_lines(lines, label)
    return " ".join(part.strip() for part in (first[VALUE_COLUMN:], *rest))


def block_end(lines: list[str]) -> int:
    """The index of the rule that closes the result block."""
    start = next(index for index, line in enumerate(lines) if line.startswith("  Result     "))
    return lines.index(RULE, start)


def printed_in_full(lines: list[str], opener: str, hanging: int) -> str:
    """A list entry that starts with `opener`, with its continuation lines (`hanging` blanks deep) joined."""
    start = next(index for index, line in enumerate(lines) if line.startswith(opener))
    end = start + 1
    while lines[end].startswith(" " * hanging):
        end += 1
    return " ".join(line.strip() for line in lines[start:end])


def quiet_report(*, extended: bool = False) -> SiteReport:
    """A site with nothing to change, no failed check and no finding, so its result is the no-change verdict."""
    inp = replace(golden_input(), scan=NoScanConfigured(), neighbors={}, wlan_profiles={}, extended=extended)
    return analyze_site(inp)


def host_key_status(report: SiteReport) -> SiteStatus:
    return SiteStatus(
        site_id=report.site_id,
        verdict=RunVerdict.NO_VERIFIABLE_AP,
        causing_sites=(report.site_id,),
        partial_reasons=(),
        no_verifiable_ap=True,
        host_key_failures={ScanFailureKind.HOST_KEY_UNKNOWN: 2, ScanFailureKind.HOST_KEY_MISMATCH: 1},
    )


def worst_case() -> tuple[SiteReport, SiteStatus]:
    """A wide site name, two access points whose wide names shorten to the same label (so both carry the MAC suffix),
    a 1024-character finding that outranks the other notes, and a run that exits 5 for both host-key failure kinds."""
    report = analyze_site(golden_input())
    first, second, *rest = report.aps
    aps = (
        replace(first, name=f"{WIDE}1", mac="02:00:00:00:00:f1"),
        replace(second, name=f"{WIDE}2", mac="02:00:00:00:00:f2"),
        *rest,
    )
    finding = Finding(severity=Severity.ERROR, code="x", message=LONG_MESSAGE, subject="s")
    report = replace(report, site_name=WIDE, aps=aps, site_findings=(finding,))
    return report, host_key_status(report)


def test_the_fixture_of_the_worst_case_is_the_worst_case() -> None:
    report, status = worst_case()
    lines = render(report, details=False, status=status, exit_code=HOST_KEY_EXIT)
    labels = [line[6:] for line in lines if line.startswith(("    ✓ ", "    ✗ ")) and "[00:f1]" in line]
    assert labels and all(cell_width(label) == 55 for label in labels)
    assert len(LONG_MESSAGE) == SENTENCE_MAX
    assert len(row_lines(lines, "Exit")) > 3


@pytest.mark.parametrize("golden", GOLDENS)
def test_the_first_24_lines_of_each_golden_hold_the_site_the_counts_the_exit_note_and_the_top_note(
    golden: Golden,
) -> None:
    first_view = (GOLDEN_DIR / golden.file).read_text(encoding="utf-8").splitlines()[:FIRST_VIEW_LINES]
    assert any(line.startswith("  Site       default  (Site-1)") for line in first_view)
    assert counts_sentence(golden_report(golden)) in " ".join(" ".join(first_view).split())
    assert f"  Exit       Partial result (band empty), exit {PARTIAL_EXIT}." in first_view
    assert any(line.startswith("  Top note   ") for line in first_view)


@pytest.mark.parametrize("golden", GOLDENS)
def test_the_first_24_lines_of_the_no_change_verdict_hold_the_site_and_the_verdict(golden: Golden) -> None:
    report = quiet_report(extended=golden.extended)
    first_view = render(report, details=golden.details, status=PLAIN_STATUS, exit_code=0)[:FIRST_VIEW_LINES]
    expected = NO_CHANGE_DETAILS if golden.details else f"{NO_CHANGE_OVERVIEW} {EVIDENCE_HINT}"
    assert any(line.startswith("  Site       default  (Site-1)") for line in first_view)
    assert row_value(first_view, "Result") == expected
    assert row_value(first_view, "Top note") == "· Neighbor RF was not evaluated: no neighbor pair is configured."


@pytest.mark.parametrize("golden", GOLDENS)
def test_the_result_block_follows_the_site_header_and_precedes_the_table_and_every_block(golden: Golden) -> None:
    report = golden_report(golden)
    lines = render(report, details=golden.details, status=partial_status(report), exit_code=PARTIAL_EXIT)
    site = next(index for index, line in enumerate(lines) if line.startswith("  Site       "))
    header_end = lines.index(RULE, site)
    assert lines[header_end + 1 : header_end + 3] == ["", RULE]
    result = header_end + 3
    assert lines[result].startswith("  Result     ")
    exit_row = next(index for index, line in enumerate(lines) if line.startswith("  Exit       "))
    top = next(index for index, line in enumerate(lines) if line.startswith("  Top note   "))
    end = block_end(lines)
    assert result < exit_row < top < end
    table = lines.index("  Transmit Power")
    first_wlan = next(index for index, line in enumerate(lines) if line.startswith("  WLAN       "))
    first_ap = next(index for index, line in enumerate(lines) if line.startswith("  AP         "))
    assert end < table < first_wlan < first_ap
    if golden.details:
        assert table < lines.index("  Environment")


@pytest.mark.parametrize("golden", GOLDENS)
def test_the_result_sentences_are_printed_once_and_leave_the_footer(golden: Golden) -> None:
    report = golden_report(golden)
    lines = render(report, details=golden.details, status=partial_status(report), exit_code=PARTIAL_EXIT)
    text = " ".join(" ".join(lines).split())
    assert text.count(counts_sentence(report)) == 1
    assert text.count(RERUN) == 1


@pytest.mark.parametrize("details", BOTH_REPORTS)
def test_the_worst_case_result_block_ends_inside_the_first_24_lines_and_no_line_is_wider_than_80_cells(
    details: bool,
) -> None:
    report, status = worst_case()
    lines = render(report, details=details, status=status, exit_code=HOST_KEY_EXIT)
    first_view = lines[:FIRST_VIEW_LINES]
    assert block_end(lines) < FIRST_VIEW_LINES
    assert any(line.startswith("  Site       ") for line in first_view)
    assert counts_sentence(report) in " ".join(" ".join(first_view).split())
    assert row_value(lines, "Exit").endswith("; exit 5.")
    assert any(line.startswith("  Top note   ") for line in first_view)
    assert max(cell_width(line) for line in lines) <= WIDTH


@pytest.mark.parametrize("details", BOTH_REPORTS)
def test_the_exit_note_of_the_worst_case_names_both_host_key_failure_kinds(details: bool) -> None:
    report, status = worst_case()
    exit_text = row_value(render(report, details=details, status=status, exit_code=HOST_KEY_EXIT), "Exit")
    assert exit_text.startswith("2 access points with host key not stored (")
    assert "), 1 with changed host key (" in exit_text
    assert exit_text.endswith("); exit 5.")


@pytest.mark.parametrize(
    ("details", "pointer"),
    [pytest.param(False, "see Notes", id="overview"), pytest.param(True, "see the findings below", id="details")],
)
def test_a_top_note_longer_than_its_lines_is_cut_at_a_word_and_points_to_the_whole_sentence(
    details: bool, pointer: str
) -> None:
    report, status = worst_case()
    lines = render(report, details=details, status=status, exit_code=HOST_KEY_EXIT)
    assert len(row_lines(lines, "Top note")) == TOP_NOTE_LINES
    shown = row_value(lines, "Top note")
    assert shown.endswith(f"… ({pointer})")
    body = shown.removesuffix(f"… ({pointer})")
    assert LONG_NOTE.startswith(body) and len(body) < len(LONG_NOTE)
    assert LONG_NOTE[len(body)] == " "
    assert body.startswith("✗ s: w000 w001 ")


def test_the_whole_top_note_is_printed_under_notes_in_the_overview() -> None:
    report, status = worst_case()
    lines = render(report, details=False, status=status, exit_code=HOST_KEY_EXIT)
    assert lines.count("  Notes:") == 1
    assert printed_in_full(lines, "    ✗ s: ", 6) == LONG_NOTE


def test_the_whole_top_note_is_printed_among_the_findings_of_the_details_report() -> None:
    report, status = worst_case()
    lines = render(report, details=True, status=status, exit_code=HOST_KEY_EXIT)
    assert printed_in_full(lines, "  ✗ s: ", 4) == LONG_NOTE


def test_a_top_note_that_fits_its_lines_is_printed_whole_without_a_pointer() -> None:
    report = analyze_site(golden_input())
    lines = render(report, details=False, status=partial_status(report), exit_code=PARTIAL_EXIT)
    shown = row_value(lines, "Top note")
    assert shown == ("* 5 GHz coverage/roaming gaps: AP-1 / AP-2, AP-2 / AP-3, AP-3 / AP-4; verify with clients.")
    assert len(row_lines(lines, "Top note")) == TOP_NOTE_LINES


class NoteCase(NamedTuple):
    findings: tuple[Finding, ...]
    notes: tuple[str, ...]


SCAN_STATE_NOTE = "· Neighbor RF was not evaluated without a scan."
ADVISORY_GAP = Finding(
    severity=Severity.ADVISORY,
    code="coverage_gap",
    message="gap",
    subject="AP-1",
    band=Band.GHZ_5,
    peers=("AP-2",),
)
ADVISORY_GAP_NOTE = "! 5 GHz coverage/roaming gaps: AP-1 / AP-2; verify with clients."
ERROR_FINDING = Finding(severity=Severity.ERROR, code="x", message="boom", subject="s")
ERROR_NOTE = "✗ s: boom"
# The notes of a site that was not scanned list the scan state first and a coverage note before any other finding, so
# the most severe note is listed after the less severe ones.
SELECTION = [
    pytest.param(
        NoteCase((ADVISORY_GAP, ERROR_FINDING), (SCAN_STATE_NOTE, ADVISORY_GAP_NOTE, ERROR_NOTE)),
        ERROR_NOTE,
        id="error-after-advisory-after-scan-state",
    ),
    pytest.param(
        NoteCase((ADVISORY_GAP,), (SCAN_STATE_NOTE, ADVISORY_GAP_NOTE)),
        ADVISORY_GAP_NOTE,
        id="advisory-after-scan-state",
    ),
    pytest.param(NoteCase((), (SCAN_STATE_NOTE,)), SCAN_STATE_NOTE, id="scan-state-alone"),
]


@pytest.mark.parametrize("details", BOTH_REPORTS)
@pytest.mark.parametrize(("case", "expected"), SELECTION)
def test_the_top_note_is_the_most_severe_note_and_not_the_first_one(
    case: NoteCase, expected: str, details: bool
) -> None:
    base = analyze_site(replace(golden_input(skip_scan=True), wlan_profiles={}))
    report = replace(base, site_findings=case.findings)
    assert tuple(note.text for note in _summary_findings(report, name)) == case.notes
    lines = render(report, details=details, status=PLAIN_STATUS, exit_code=0)
    assert row_value(lines, "Top note") == expected


def note_of(severity: Severity) -> _Note:
    return _Note(severity, f"{MARK[severity]} {severity.value} note")


@pytest.mark.parametrize(
    ("listed_first", "listed_second"),
    [pytest.param(a, b, id=f"{a.value}-then-{b.value}") for a, b in permutations(SEVERITY_RANK, 2)],
)
def test_of_two_notes_the_more_severe_tops_whichever_is_listed_first(
    listed_first: Severity, listed_second: Severity
) -> None:
    winner = min(listed_first, listed_second, key=SEVERITY_RANK.index)
    assert _top_note([note_of(listed_first), note_of(listed_second)], "see Notes", None) == note_of(winner).text


def test_of_equal_severity_the_first_listed_note_tops() -> None:
    notes = [_Note(Severity.ADVISORY, "! first"), _Note(Severity.ADVISORY, "! second")]
    assert _top_note(notes, "see Notes", None) == "! first"
    assert _top_note(notes[::-1], "see Notes", None) == "! second"


def test_without_notes_there_is_no_top_note_and_the_block_has_no_such_row() -> None:
    report = analyze_site(golden_input())
    assert _top_note([], "see Notes", WIDTH) is None
    block = _result_block(report, PLAIN_STATUS, 0, PLAIN_STEPS, [], WIDTH, details=False)
    assert block == [RULE, f"  Result     {counts_sentence(report)} {RERUN} {EVIDENCE_HINT}", RULE, ""]


def words(count: int, *, wide: bool = False) -> str:
    """`count` different words of eight terminal cells each: ASCII, or four wide characters (four code points)."""
    return " ".join(f"w{index:07d}" if not wide else chr(0x4E00 + index) * 4 for index in range(count))


# Under `  Top note   ` (13 cells) a line holds 67 cells and a word takes 8 plus a blank: seven words fill line 1 (62
# cells). Line 2 holds k words, the ellipsis and the whole pointer: 9k - 1 + 1 + 3 + len(pointer) <= 67, so k = 6 for
# `see Notes` and k = 4 for `see the findings below`; a longer pointer would wrap onto a third line.
@pytest.mark.parametrize("wide", [pytest.param(False, id="ascii"), pytest.param(True, id="wide")])
@pytest.mark.parametrize(
    ("pointer", "kept_words"),
    [pytest.param("see Notes", 7 + 6, id="overview"), pytest.param("see the findings below", 7 + 4, id="details")],
)
def test_a_top_note_of_two_full_lines_is_whole_and_one_word_more_is_cut(
    pointer: str, kept_words: int, wide: bool
) -> None:
    full = words(14, wide=wide)
    assert _top_note([_Note(Severity.WARNING, full)], pointer, WIDTH) == full
    cut = _top_note([_Note(Severity.WARNING, words(15, wide=wide))], pointer, WIDTH)
    assert cut == f"{words(kept_words, wide=wide)}… ({pointer})"


def test_a_top_note_is_never_cut_without_a_width() -> None:
    assert _top_note([_Note(Severity.WARNING, words(200))], "see Notes", None) == words(200)


@pytest.mark.parametrize("details", BOTH_REPORTS)
def test_only_the_overview_points_at_the_details(details: bool) -> None:
    report = analyze_site(golden_input())
    lines = render(report, details=details, status=partial_status(report), exit_code=PARTIAL_EXIT)
    assert "--details" in EVIDENCE_HINT
    result = row_value(lines, "Result")
    if details:
        assert "Full evidence" not in " ".join(" ".join(lines).split())
        assert result == f"{counts_sentence(report)} {RERUN}"
    else:
        assert result == f"{counts_sentence(report)} {RERUN} {EVIDENCE_HINT}"


def test_the_details_report_of_a_clean_site_does_not_point_at_itself_either() -> None:
    report = quiet_report()
    lines = render(report, details=True, status=PLAIN_STATUS, exit_code=0)
    assert row_value(lines, "Result") == NO_CHANGE_DETAILS


@pytest.mark.parametrize("details", BOTH_REPORTS)
@pytest.mark.parametrize("label", ["Result", "Top note"])
def test_a_folded_row_of_the_golden_site_continues_under_its_value_column(details: bool, label: str) -> None:
    report = analyze_site(golden_input())
    lines = render(report, details=details, status=partial_status(report), exit_code=PARTIAL_EXIT)
    continuations = row_lines(lines, label)[1:]
    assert continuations
    assert all(line.startswith(" " * VALUE_COLUMN) and line[VALUE_COLUMN] != " " for line in continuations)


@pytest.mark.parametrize("details", BOTH_REPORTS)
@pytest.mark.parametrize("label", ["Result", "Exit", "Top note"])
def test_a_folded_row_of_the_worst_case_continues_under_its_value_column(details: bool, label: str) -> None:
    report, status = worst_case()
    lines = render(report, details=details, status=status, exit_code=HOST_KEY_EXIT)
    continuations = row_lines(lines, label)[1:]
    assert continuations
    assert all(line.startswith(" " * VALUE_COLUMN) and line[VALUE_COLUMN] != " " for line in continuations)


@pytest.mark.parametrize("details", BOTH_REPORTS)
def test_the_closing_sentence_under_the_table_continues_under_its_own_indent(details: bool) -> None:
    report = analyze_site(golden_input())
    lines = render(report, details=details, status=partial_status(report), exit_code=PARTIAL_EXIT)
    start = next(index for index, line in enumerate(lines) if line.startswith("  Headroom above the demonstrated"))
    assert lines[start + 1].startswith("  ") and not lines[start + 1].startswith("   ")
    assert lines[start + 1].strip() and lines[start + 2] == ""


@pytest.mark.parametrize("details", BOTH_REPORTS)
def test_without_a_width_every_row_of_the_block_stays_one_line(details: bool) -> None:
    report, status = worst_case()
    lines = render(report, details=details, status=status, exit_code=HOST_KEY_EXIT, width=None)
    for label, value_start in (("Result", counts_sentence(report)), ("Exit", "2 access points"), ("Top note", "✗ s: ")):
        row = row_lines(lines, label)
        assert len(row) == 1 and row[0][VALUE_COLUMN:].startswith(value_start)
    assert row_value(lines, "Top note") == LONG_NOTE
    assert max(cell_width(line) for line in lines) > WIDTH


def test_every_row_of_the_block_carries_the_value_column_it_is_folded_under() -> None:
    report = analyze_site(golden_input())
    block = _result_block(
        report, partial_status(report), PARTIAL_EXIT, PLAIN_STEPS, [note_of(Severity.WARNING)], WIDTH, details=True
    )
    rows = [line for line in block if line.startswith("  ") and line != RULE]
    assert len(rows) == 3 and all(isinstance(line, Row) and line.column == VALUE_COLUMN for line in rows)
    assert block == [
        RULE,
        f"  Result     {counts_sentence(report)} {RERUN}",
        f"  Exit       Partial result (band empty), exit {PARTIAL_EXIT}.",
        "  Top note   * warning note",
        RULE,
        "",
    ]


def with_channel_change(report: SiteReport) -> SiteReport:
    plan = ExtendedChannelPlan(
        bands=(
            BandChannelPlan(
                band=Band.GHZ_5,
                status=ChannelPlanStatus.RECOMMENDED,
                reason=None,
                method=ChannelPlanMethod.EXACT,
                assignments=(ChannelAssignment(ap="AP-1", current=44, proposed=100, width_mhz=80),),
                own_conflicts_before=1,
                own_conflicts_after=0,
                own_pressure_before=10,
                own_pressure_after=0,
                foreign_overlaps_before=2,
                foreign_overlaps_after=2,
                data_gaps=(),
            ),
        ),
        search_budget=1_000,
    )
    deferred = apply_deferrals(
        report.aps,
        report.compliance,
        {summary.wlan: summary.broadcasting for summary in report.roaming},
        {evaluation.wlan for evaluation in report.compliance.evaluations},
        plan,
    )
    return replace(report, aps=deferred.aps, compliance=deferred.compliance, extended_channel_plan=plan)


def test_the_result_sentences_of_a_site_with_changes_count_them_and_say_what_waits() -> None:
    report = with_channel_change(analyze_site(golden_input()))
    assert (report.actionable_changes, report.pending_tx_changes, report.failed_checks, report.waiting_items) == (
        3,
        3,
        6,
        1,
    )
    common = (
        "3 pending setting change(s) (3 transmit power) and 6 failed WLAN check(s). "
        "A site-wide channel change is proposed below. 1 further item(s) wait until the proposed changes are applied. "
        f"{RERUN}"
    )
    assert _result_sentences(report, details=True) == common
    assert _result_sentences(report, details=False) == f"{common} {EVIDENCE_HINT}"


def test_the_result_sentences_of_a_site_whose_changes_all_wait_point_at_nothing_above() -> None:
    moved = with_channel_change(analyze_site(golden_input()))
    by = next(r.deferred_by for r in moved.recommendations if r.deferred_by is not None)
    waiting = replace(
        moved,
        aps=tuple(
            replace(
                ap,
                bands=tuple(
                    replace(
                        band,
                        recommendations=tuple(
                            replace(r, deferred_by=by) if r.is_change else r for r in band.recommendations
                        ),
                    )
                    for band in ap.bands
                ),
            )
            for ap in moved.aps
        ),
        compliance=replace(
            moved.compliance,
            evaluations=tuple(
                replace(
                    e,
                    checks=tuple(replace(c, deferred_by=by) if c.status is CheckStatus.FAILED else c for c in e.checks),
                )
                for e in moved.compliance.evaluations
            ),
        ),
    )
    assert (waiting.actionable_changes, waiting.failed_checks) == (0, 0) and waiting.waiting_items > 0
    assert _result_sentences(waiting, details=True) == (
        "A site-wide channel change is proposed below. "
        f"{waiting.waiting_items} further item(s) wait until the proposed changes are applied. {RERUN}"
    )


def test_the_result_sentences_of_a_site_without_changes_give_the_verdict() -> None:
    report = quiet_report()
    assert (report.actionable_changes, report.failed_checks, report.waiting_items) == (0, 0, 0)
    assert _result_sentences(report, details=True) == NO_CHANGE_DETAILS
    assert _result_sentences(report, details=False) == f"{NO_CHANGE_OVERVIEW} {EVIDENCE_HINT}"


def test_the_result_sentences_of_a_site_with_failed_checks_only_still_count_them_and_say_to_rerun() -> None:
    report = analyze_site(replace(golden_input(), scan=NoScanConfigured(), neighbors={}))
    assert (report.actionable_changes, report.failed_checks, report.waiting_items) == (0, 6, 0)
    expected = f"0 pending setting change(s) (0 transmit power) and 6 failed WLAN check(s). {RERUN}"
    assert _result_sentences(report, details=True) == expected
    assert _result_sentences(report, details=False) == f"{expected} {EVIDENCE_HINT}"


def test_the_result_sentences_of_a_site_with_only_a_channel_change_name_it_and_say_to_rerun() -> None:
    report = with_channel_change(quiet_report())
    assert (report.actionable_changes, report.failed_checks, report.waiting_items) == (0, 0, 0)
    assert _result_sentences(report, details=True) == f"A site-wide channel change is proposed below. {RERUN}"


@pytest.mark.parametrize("details", BOTH_REPORTS)
def test_the_no_change_verdict_is_printed_once_and_leaves_the_footer(details: bool) -> None:
    lines = render(quiet_report(), details=details, status=PLAIN_STATUS, exit_code=0)
    text = " ".join(" ".join(lines).split())
    assert text.count("No changes recommended in the available data") == 1


def test_the_details_result_of_a_site_without_changes_sends_the_reader_to_the_findings() -> None:
    report = quiet_report()
    report = replace(report, site_findings=(ADVISORY_GAP,))
    assert (
        _result_sentences(report, details=True)
        == "No setting changes recommended; RF findings below still need review."
    )
    assert _result_sentences(report, details=False) == f"{NO_CHANGE_OVERVIEW} {EVIDENCE_HINT}"


@pytest.mark.parametrize("details", BOTH_REPORTS)
def test_a_run_that_exits_0_prints_no_exit_row(details: bool) -> None:
    report = analyze_site(golden_input())
    lines = render(report, details=details, status=PLAIN_STATUS, exit_code=0)
    assert not any(line.startswith("  Exit ") for line in lines)
    assert any(line.startswith("  Result     ") for line in lines)


@pytest.mark.parametrize("details", BOTH_REPORTS)
@pytest.mark.parametrize("exit_code", [PARTIAL_EXIT, HOST_KEY_EXIT])
def test_the_exit_row_of_a_partial_site_carries_the_exit_code_it_is_given(details: bool, exit_code: int) -> None:
    report = analyze_site(golden_input())
    lines = render(report, details=details, status=partial_status(report), exit_code=exit_code)
    assert row_lines(lines, "Exit") == [f"  Exit       Partial result (band empty), exit {exit_code}."]


@pytest.mark.parametrize("details", BOTH_REPORTS)
@pytest.mark.parametrize("exit_code", [HOST_KEY_EXIT, PARTIAL_EXIT])
def test_the_exit_row_of_a_site_without_a_verifiable_access_point_carries_the_exit_code_it_is_given(
    details: bool, exit_code: int
) -> None:
    report = analyze_site(golden_input())
    lines = render(report, details=details, status=host_key_status(report), exit_code=exit_code)
    numbers = re.findall(r"exit (\d+)", row_value(lines, "Exit"))
    assert numbers == [str(exit_code)]
