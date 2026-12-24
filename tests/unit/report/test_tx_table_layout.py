"""The site-wide transmit-power table: its column budget, the edges of its columns in every row of both reports, the
rows whose label does not fit, the lines under a row, and the one caveat sentence under the table."""

import re
import unicodedata
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from tests.unit.analysis.builders import golden_input
from tests.unit.printed import PLAIN_STATUS, PLAIN_STEPS
from tests.unit.report import tx_table
from unifiwifioptimizer.adapters.unifi.validate import ANTENNA_GAIN_RANGE, TX_POWER_RANGE
from unifiwifioptimizer.analysis.site_analyzer import analyze_site
from unifiwifioptimizer.domain.models import Band, TxPowerMode
from unifiwifioptimizer.domain.report import ApReport, BandReport, Deferral, RecommendationKind, SiteReport
from unifiwifioptimizer.report import text as report_text
from unifiwifioptimizer.report.text import HEADROOM_CAVEAT, RULE, UNVERIFIED_ROW_NOTE, render_overview, render_report

GOLDEN = Path(__file__).parents[2] / "fixtures" / "golden"
GOLDEN_FILES = ("run_overview.txt", "run_overview_extended.txt", "run_default.txt")
BASE = analyze_site(golden_input())

# The documented budget: 4 + 2 + (14 + 7 + 6 + 6 + 9 + 6 + 13 + 6) + 7 gaps = 80.
BUDGET = {
    "TX_INDENT": 4,
    "TX_MARK_CELLS": 2,
    "TX_AP": 14,
    "TX_BAND": 7,
    "TX_MODE": 6,
    "TX_SET": 6,
    "TX_EFFECTIVE": 9,
    "TX_EIRP": 6,
    "TX_TARGET": 13,
    "TX_TARGET_EIRP": 6,
    "TX_GAPS": 7,
}
COLUMN_WIDTHS = (14, 7, 6, 6, 9, 6, 13, 6)
# The first cell of each column and the cell after its last one, counted from the start of the line.
COLUMN_STARTS = (6, 21, 29, 36, 43, 53, 60, 74)
COLUMN_ENDS = (20, 28, 35, 42, 52, 59, 73, 80)
LINE_CELLS = 80
AP_CELLS = 14
CONTINUATION_OFFSET = 6
CONTINUATION = " " * CONTINUATION_OFFSET
TEXT_COLUMN_CELLS = (r"AP-\d +", r"(2\.4|5) GHz *", r"(Auto|Custom) *")
NUMBER_COLUMN_CELLS = (
    r" *(\d+ dBm|none)",
    r" *(\d+ dBm|none)",
    r" *(\d+ dBm|none)",
    r" *((Custom )?\d+ dBm|none)",
    r" *(\d+ dBm|none)",
)
HELD_NOTE = "no change: at the effective maximum"
# The details report prints the label of a band's value rows in 24 cells after the mark.
DETAILS_VALUE_COLUMN = 31


def overview(report: SiteReport) -> str:
    return render_overview(report, steps=PLAIN_STEPS, status=PLAIN_STATUS, exit_code=0)


def details(report: SiteReport, width: int | None = report_text.WIDTH) -> str:
    return render_report(report, width, steps=PLAIN_STEPS, status=PLAIN_STATUS, exit_code=0)


Renderer = Callable[[SiteReport], str]
RENDERERS = [pytest.param(overview, id="overview"), pytest.param(details, id="details")]


def map_bands(report: SiteReport, change: Callable[[ApReport, BandReport], BandReport]) -> SiteReport:
    return replace(
        report,
        aps=tuple(replace(ap, bands=tuple(change(ap, band) for band in ap.bands)) for ap in report.aps),
    )


def with_tx(report: SiteReport, ap_name: str, band: Band, **changes: Any) -> SiteReport:
    def change(ap: ApReport, b: BandReport) -> BandReport:
        return replace(b, tx=replace(b.tx, **changes)) if (ap.name, b.band) == (ap_name, band) else b

    return map_bands(report, change)


def with_tx_rec(report: SiteReport, ap_name: str, band: Band, **changes: Any) -> SiteReport:
    def change(ap: ApReport, b: BandReport) -> BandReport:
        if (ap.name, b.band) != (ap_name, band):
            return b
        recs = tuple(replace(r, **changes) if r.setting == "tx_power" else r for r in b.recommendations)
        return replace(b, recommendations=recs)

    return map_bands(report, change)


def without_unverified_headroom(report: SiteReport) -> SiteReport:
    return map_bands(
        report,
        lambda ap, b: replace(
            b, recommendations=tuple(replace(r, unverified_headroom=False) for r in b.recommendations)
        ),
    )


def renamed(report: SiteReport, old: str, new: str) -> SiteReport:
    return replace(report, aps=tuple(replace(ap, name=new) if ap.name == old else ap for ap in report.aps))


def band_of(report: SiteReport, ap_name: str, band: Band) -> BandReport:
    return next(b for ap in report.aps if ap.name == ap_name for b in ap.bands if b.band is band)


def table_top(lines: list[str]) -> int:
    top = lines.index("  Transmit Power")
    assert lines[top - 1] == RULE
    assert lines[top + 1] == RULE
    assert lines[top + 2] == ""
    return top


def group_row(text: str) -> str:
    lines = text.splitlines()
    return lines[table_top(lines) + 3]


def title_row(text: str) -> str:
    lines = text.splitlines()
    return lines[table_top(lines) + 4]


def body(text: str) -> list[str]:
    """The lines between the title row and the blank line that ends the rows."""
    return tx_table.section(text)


def caveat(text: str) -> list[str]:
    """The lines under the table: none when a rule follows the blank line that ends the rows."""
    lines = text.splitlines()
    index = table_top(lines) + 5 + len(body(text)) + 1
    found: list[str] = []
    while lines[index] not in ("", RULE):
        found.append(lines[index])
        index += 1
    return found


def block(text: str) -> list[str]:
    """The table with its rules and caveat, up to the rule that opens the next section."""
    lines = text.splitlines()
    top = table_top(lines)
    return lines[top - 1 : lines.index(RULE, top + 2)]


def row_indexes(lines: list[str]) -> list[int]:
    """The lines of a table body that open with a mark: a continuation line opens with a blank at that cell."""
    return [i for i, line in enumerate(lines) if line[report_text.TX_INDENT] != " "]


def table_rows(text: str) -> list[str]:
    lines = body(text)
    return [lines[i] for i in row_indexes(lines)]


def row_line(text: str, ap: str, band: str) -> str:
    return next(line for line in table_rows(text) if tuple(tx_table.cells(line)[:2]) == (ap, band))


def placed(parts: list[tuple[int, str]]) -> str:
    """A line with each text laid so that it starts at the given cell."""
    cells = [" "] * LINE_CELLS
    for start, word in parts:
        cells[start : start + len(word)] = list(word)
    return "".join(cells).rstrip()


def assert_row_edges(line: str) -> None:
    assert len(line) == LINE_CELLS, line
    for index, pattern in enumerate(TEXT_COLUMN_CELLS):
        cell = line[COLUMN_STARTS[index] : COLUMN_ENDS[index]]
        assert re.fullmatch(pattern, cell), (index, cell, line)
    for offset, pattern in enumerate(NUMBER_COLUMN_CELLS):
        index = offset + len(TEXT_COLUMN_CELLS)
        cell = line[COLUMN_STARTS[index] : COLUMN_ENDS[index]]
        assert re.fullmatch(pattern, cell), (index, cell, line)
    for end in COLUMN_ENDS[:-1]:
        assert line[end] == " ", (end, line)


def cell_slice(line: str, start: int, end: int) -> str:
    """`line` between two cells, an East Asian wide character taking two."""
    cells: list[str] = []
    for char in line:
        cells += [char, ""] if unicodedata.east_asian_width(char) in ("W", "F") else [char]
    return "".join(cells[start:end])


TABLES = {
    **{golden: (GOLDEN / golden).read_text(encoding="utf-8") for golden in GOLDEN_FILES},
    "rendered overview": overview(BASE),
    "rendered details": details(BASE),
}


def test_the_documented_column_budget_adds_up_to_the_report_width_exactly() -> None:
    assert report_text.WIDTH == LINE_CELLS
    assert BUDGET["TX_INDENT"] + BUDGET["TX_MARK_CELLS"] + sum(COLUMN_WIDTHS) + BUDGET["TX_GAPS"] == LINE_CELLS
    assert tx_table.COLUMN_WIDTHS == COLUMN_WIDTHS
    assert len(COLUMN_WIDTHS) - 1 == report_text.TX_GAPS
    assert tx_table.STARTS == COLUMN_STARTS
    assert tuple(start + width for start, width in zip(COLUMN_STARTS, COLUMN_WIDTHS, strict=True)) == COLUMN_ENDS


@pytest.mark.parametrize("constant", sorted(BUDGET))
def test_every_column_keeps_the_width_the_budget_gives_it(constant: str) -> None:
    assert getattr(report_text, constant) == BUDGET[constant]


@pytest.mark.parametrize("source", TABLES)
def test_every_row_of_the_tables_puts_the_text_columns_and_the_numbers_at_the_same_cells(source: str) -> None:
    rows = table_rows(TABLES[source])
    assert len(rows) == 8
    for line in rows:
        assert_row_edges(line)


@pytest.mark.parametrize("source", TABLES)
def test_the_header_rows_of_the_tables_sit_over_their_columns(source: str) -> None:
    text = TABLES[source]
    assert group_row(text) == placed([(COLUMN_STARTS[2], "Now"), (COLUMN_STARTS[6], "Target")])
    left = [(COLUMN_STARTS[0], "Access point"), (COLUMN_STARTS[1], "Band"), (COLUMN_STARTS[2], "Mode")]
    right = [
        (COLUMN_ENDS[3], "Set"),
        (COLUMN_ENDS[4], "Effective"),
        (COLUMN_ENDS[5], "EIRP"),
        (COLUMN_ENDS[6], "Mode, set"),
        (COLUMN_ENDS[7], "EIRP"),
    ]
    assert title_row(text) == placed([*left, *[(end - len(word), word) for end, word in right]])


@pytest.mark.parametrize("source", TABLES)
def test_the_table_has_a_row_per_access_point_and_band_in_the_order_of_the_access_point_blocks(source: str) -> None:
    rows = table_rows(TABLES[source])
    assert [tuple(tx_table.cells(line)[:2]) for line in rows] == [
        (ap, band) for ap in ("AP-1", "AP-2", "AP-3", "AP-4") for band in ("2.4 GHz", "5 GHz")
    ]


def test_the_goldens_of_the_three_reports_hold_the_same_table_block() -> None:
    blocks = [block((GOLDEN / golden).read_text(encoding="utf-8")) for golden in GOLDEN_FILES]
    assert blocks[0] == blocks[1] == blocks[2]
    assert blocks[0][1] == "  Transmit Power"


REPORTS = {
    "golden": BASE,
    "unverified-free": without_unverified_headroom(BASE),
    "label wider than the column": renamed(BASE, "AP-1", "Building-A-Floor-2-E"),
    "wide label": renamed(BASE, "AP-1", "漢" * 8),
    "skipped scan": analyze_site(golden_input(skip_scan=True)),
    "deferred row": with_tx_rec(BASE, "AP-1", Band.GHZ_5, deferred_by=Deferral.CHANNEL_PLAN),
}


@pytest.mark.parametrize("report", REPORTS.values(), ids=list(REPORTS))
def test_both_reports_print_the_same_table_block_for_the_same_report(report: SiteReport) -> None:
    assert block(overview(report)) == block(details(report))


@pytest.mark.parametrize(
    "label",
    [
        pytest.param("X" * AP_CELLS, id="ascii label of exactly the column width"),
        pytest.param("漢" * 7, id="wide label of 7 characters in exactly 14 cells"),
    ],
)
@pytest.mark.parametrize("render", RENDERERS)
def test_a_label_that_takes_exactly_the_column_stays_on_its_row_line_and_leaves_the_columns_where_they_are(
    render: Renderer, label: str
) -> None:
    reference = body(render(BASE))
    lines = body(render(renamed(BASE, "AP-1", label)))
    assert lines[0] == reference[0][: COLUMN_STARTS[0]] + label + reference[0][COLUMN_ENDS[0] :]
    assert lines[1] == reference[1][: COLUMN_STARTS[0]] + label + reference[1][COLUMN_ENDS[0] :]
    assert cell_slice(lines[0], COLUMN_STARTS[1], LINE_CELLS) == reference[0][COLUMN_STARTS[1] :]
    assert cell_slice(lines[1], COLUMN_STARTS[1], LINE_CELLS) == reference[1][COLUMN_STARTS[1] :]
    assert lines[2:] == reference[2:]


@pytest.mark.parametrize(
    "label",
    [
        pytest.param("Y" * (AP_CELLS + 1), id="ascii label one cell too wide"),
        pytest.param("漢" * 8, id="wide label of 8 characters in 16 cells"),
        pytest.param("Building-A-Floor-2-E", id="long label"),
    ],
)
@pytest.mark.parametrize("render", RENDERERS)
def test_a_label_wider_than_the_column_stands_whole_on_its_own_line_and_the_numbers_follow_under_their_columns(
    render: Renderer, label: str
) -> None:
    reference = body(render(BASE))
    lines = body(render(renamed(BASE, "AP-1", label)))
    first_mark, second_mark = reference[0][report_text.TX_INDENT], reference[1][report_text.TX_INDENT]
    assert lines[0] == f"    {first_mark} {label}"
    assert lines[1] == reference[0][:4] + "  " + " " * AP_CELLS + reference[0][COLUMN_ENDS[0] :]
    assert lines[2] == f"    {second_mark} {label}"
    assert lines[3] == reference[1][:4] + "  " + " " * AP_CELLS + reference[1][COLUMN_ENDS[0] :]
    assert lines[4] == CONTINUATION + UNVERIFIED_ROW_NOTE
    assert lines[5:] == reference[3:]
    assert tx_table.cells(lines[1]) == ["", "2.4 GHz", "Auto", "none", "17 dBm", "20 dBm", "none", "none"]
    assert tx_table.cells(lines[3]) == ["", "5 GHz", "Auto", "none", "20 dBm", "23 dBm", "Custom 23 dBm", "26 dBm"]


ROW_CASES = [
    pytest.param(
        with_tx_rec(BASE, "AP-1", Band.GHZ_5, recommended=22),
        "AP-1",
        Band.GHZ_5,
        ["Auto", "none", "20 dBm", "23 dBm", "Custom 22 dBm", "25 dBm"],
        id="Auto to Custom",
    ),
    pytest.param(
        with_tx_rec(BASE, "AP-2", Band.GHZ_2, recommended=12),
        "AP-2",
        Band.GHZ_2,
        ["Custom", "6 dBm", "6 dBm", "10 dBm", "12 dBm", "16 dBm"],
        id="Custom",
    ),
    pytest.param(
        BASE, "AP-2", Band.GHZ_5, ["Custom", "24 dBm", "18 dBm", "23 dBm", "none", "none"], id="held, no target"
    ),
    pytest.param(
        with_tx(BASE, "AP-3", Band.GHZ_2, effective_dbm=None),
        "AP-3",
        Band.GHZ_2,
        ["Custom", "11 dBm", "none", "none", "17 dBm", "20 dBm"],
        id="no effective power",
    ),
    pytest.param(
        with_tx(BASE, "AP-3", Band.GHZ_2, antenna_gain_dbi=None),
        "AP-3",
        Band.GHZ_2,
        ["Custom", "11 dBm", "11 dBm", "none", "17 dBm", "none"],
        id="no antenna gain",
    ),
]


@pytest.mark.parametrize(("report", "ap", "band", "cells"), ROW_CASES)
@pytest.mark.parametrize("render", RENDERERS)
def test_a_row_shows_mode_set_effective_eirp_and_target_in_its_columns(
    render: Renderer, report: SiteReport, ap: str, band: Band, cells: list[str]
) -> None:
    text = render(report)
    assert tx_table.row(text, ap, band.label) == cells
    assert_row_edges(row_line(text, ap, band.label))


def test_an_auto_radio_shows_no_set_value_although_the_controller_keeps_a_stale_one() -> None:
    stale = band_of(BASE, "AP-1", Band.GHZ_5).tx
    assert stale.configured_dbm == 19
    assert tx_table.row(overview(BASE), "AP-1", "5 GHz")[1] == "none"


NOTE_CASES = [
    pytest.param(BASE, "AP-2", Band.GHZ_5, HELD_NOTE, id="held"),
    pytest.param(BASE, "AP-1", Band.GHZ_5, UNVERIFIED_ROW_NOTE, id="headroom unverified"),
    pytest.param(
        analyze_site(golden_input(skip_scan=True)), "AP-1", Band.GHZ_2, "no scan ran", id="missing precondition"
    ),
    pytest.param(
        with_tx_rec(BASE, "AP-1", Band.GHZ_5, deferred_by=Deferral.CHANNEL_PLAN),
        "AP-1",
        Band.GHZ_5,
        "provisional: re-run after the channel changes are applied",
        id="deferred by the channel plan",
    ),
    pytest.param(
        with_tx_rec(BASE, "AP-1", Band.GHZ_5, deferred_by=Deferral.TX_CHANGE),
        "AP-1",
        Band.GHZ_5,
        "provisional: re-run after the transmit-power changes are applied",
        id="deferred by a transmit-power change",
    ),
]


@pytest.mark.parametrize(("report", "ap", "band", "note"), NOTE_CASES)
@pytest.mark.parametrize("render", RENDERERS)
def test_the_line_under_a_row_sits_under_the_access_point_column_and_is_the_only_one(
    render: Renderer, report: SiteReport, ap: str, band: Band, note: str
) -> None:
    lines = body(render(report))
    index = next(i for i in row_indexes(lines) if tuple(tx_table.cells(lines[i])[:2]) == (ap, band.label))
    assert lines[index + 1] == CONTINUATION + note
    assert index + 2 == len(lines) or index + 2 in row_indexes(lines)


@pytest.mark.parametrize("render", RENDERERS)
def test_a_line_under_a_row_that_does_not_fit_folds_under_the_access_point_column(render: Renderer) -> None:
    reason = " ".join(f"word{i}" for i in range(30))
    held = with_tx_rec(BASE, "AP-1", Band.GHZ_5, kind=RecommendationKind.HELD, reason=reason)
    lines = body(render(held))
    index = next(i for i in row_indexes(lines) if tuple(tx_table.cells(lines[i])[:2]) == ("AP-1", "5 GHz"))
    following = lines[index + 1 : row_indexes(lines)[row_indexes(lines).index(index) + 1]]
    assert len(following) > 1
    for line in following:
        assert re.fullmatch(rf" {{{CONTINUATION_OFFSET}}}\S.*", line), line
        assert len(line) <= LINE_CELLS
    assert " ".join(line.strip() for line in following) == f"no change: {reason}"


@pytest.mark.parametrize(
    ("report", "unverified"),
    [
        pytest.param(BASE, 4, id="four rows unverified"),
        pytest.param(
            with_tx_rec(without_unverified_headroom(BASE), "AP-1", Band.GHZ_5, unverified_headroom=True),
            1,
            id="one row unverified",
        ),
        pytest.param(without_unverified_headroom(BASE), 0, id="no row unverified"),
        pytest.param(
            with_tx_rec(
                with_tx_rec(without_unverified_headroom(BASE), "AP-1", Band.GHZ_5, unverified_headroom=True),
                "AP-1",
                Band.GHZ_5,
                deferred_by=Deferral.CHANNEL_PLAN,
            ),
            0,
            id="the one unverified row waits for another change and says that instead",
        ),
    ],
)
@pytest.mark.parametrize("render", RENDERERS)
def test_one_caveat_sentence_stands_under_the_table_when_a_row_is_unverified_and_never_otherwise(
    render: Renderer, report: SiteReport, unverified: int
) -> None:
    text = render(report)
    assert sum(line == CONTINUATION + UNVERIFIED_ROW_NOTE for line in body(text)) == unverified
    assert " ".join(text.split()).count(HEADROOM_CAVEAT) == (1 if unverified else 0)
    lines = caveat(text)
    if unverified:
        assert all(re.fullmatch(r"  \S.*", line) for line in lines)
        assert " ".join(line.strip() for line in lines) == HEADROOM_CAVEAT
    else:
        assert lines == []


def power_rows(text: str) -> list[str]:
    """The values of the `Transmit Power` rows inside the access point blocks."""
    return [
        line[DETAILS_VALUE_COLUMN:]
        for line in text.splitlines()
        if line.startswith("    ") and line[6:20] == "Transmit Power"
    ]


@pytest.mark.parametrize("golden", GOLDEN_FILES[:2])
def test_the_access_point_blocks_of_the_overview_carry_no_transmit_power_row(golden: str) -> None:
    assert power_rows((GOLDEN / golden).read_text(encoding="utf-8")) == []
    assert power_rows(overview(BASE)) == []


def test_the_details_report_prints_a_transmit_power_row_only_for_a_change_and_only_its_derivation() -> None:
    assert power_rows(details(BASE, None)) == [
        "raise by 3 dB from 20 dBm",
        "raise by 4 dB from 6 dBm",
        "raise by 6 dB from 11 dBm",
        "raise by 7 dB from 10 dBm",
    ]


@pytest.mark.parametrize(
    ("current", "recommended", "derivation"),
    [
        (20, 23, "raise by 3 dB from 20 dBm"),
        (23, 20, "reduce by 3 dB from 23 dBm"),
        (17, 18, "raise by 1 dB from 17 dBm"),
        (30, 12, "reduce by 18 dB from 30 dBm"),
    ],
)
def test_a_changing_band_states_the_direction_and_size_of_the_change_from_its_current_power(
    current: int, recommended: int, derivation: str
) -> None:
    report = with_tx_rec(BASE, "AP-1", Band.GHZ_5, current=current, recommended=recommended)
    assert power_rows(details(report, None))[0] == derivation


@pytest.mark.parametrize(
    "report",
    [
        pytest.param(replace(BASE, aps=()), id="no access point"),
        pytest.param(replace(BASE, aps=tuple(replace(ap, bands=()) for ap in BASE.aps)), id="no access point band"),
    ],
)
@pytest.mark.parametrize("render", RENDERERS)
def test_a_site_without_an_access_point_band_prints_no_table(render: Renderer, report: SiteReport) -> None:
    text = render(report)
    assert "  Transmit Power" not in text.splitlines()
    assert "Mode, set" not in text
    assert "Access point  " not in text


def widest_dbm(low: int, high: int) -> int:
    return max(len(f"{value} dBm") for value in (low, high))


def test_every_column_is_as_wide_as_the_widest_value_the_parser_lets_through() -> None:
    power = widest_dbm(TX_POWER_RANGE.start, TX_POWER_RANGE.stop - 1)
    eirp = widest_dbm(
        TX_POWER_RANGE.start + ANTENNA_GAIN_RANGE.start, TX_POWER_RANGE.stop - 1 + ANTENNA_GAIN_RANGE.stop - 1
    )
    widest = {
        "TX_BAND": max(len(band.label) for band in Band),
        "TX_MODE": max(len(mode.value) for mode in TxPowerMode),
        "TX_SET": max(power, len("Set")),
        "TX_EFFECTIVE": max(power, len("Effective")),
        "TX_EIRP": max(eirp, len("EIRP")),
        "TX_TARGET": max(len("Custom ") + power, len("Mode, set")),
        "TX_TARGET_EIRP": max(eirp, len("EIRP")),
    }
    for name, cells in widest.items():
        assert getattr(report_text, name) >= cells, name


@pytest.mark.parametrize("label", ["Building-A-Floor-2-E", "漢" * 8, "漢" * 7])
def test_the_table_reader_finds_a_row_whose_label_is_wide_or_stands_on_its_own_line(label: str) -> None:
    text = overview(renamed(BASE, "AP-1", label))
    assert tx_table.row(text, label, "2.4 GHz") == tx_table.row(overview(BASE), "AP-1", "2.4 GHz")
    assert tx_table.row(text, "AP-2", "5 GHz") == tx_table.row(overview(BASE), "AP-2", "5 GHz")


@pytest.mark.parametrize(
    ("mode", "mode_cell", "set_cell"),
    [
        (None, "none", "15 dBm"),
        (TxPowerMode.CUSTOM, "Custom", "15 dBm"),
        (TxPowerMode.AUTO, "Auto", "none"),
    ],
)
def test_the_set_value_is_shown_for_a_radio_without_a_mode_and_for_custom_but_not_for_an_automatic_one(
    mode: TxPowerMode | None, mode_cell: str, set_cell: str
) -> None:
    report = with_tx(BASE, "AP-1", Band.GHZ_5, mode=mode, configured_dbm=15)
    assert tx_table.row(overview(report), "AP-1", "5 GHz")[:2] == [mode_cell, set_cell]
