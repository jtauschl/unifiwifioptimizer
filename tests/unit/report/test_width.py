"""No line of the report, of `sites` or of `site` is wider than 80 terminal cells, and a folded line continues under its
value column.

The limit is the literal 80 of the terminal, not the renderer's constant, so a changed constant fails here. The one
allowed overrun is a single unbreakable token wider than the room it is folded into: the goldens hold none.
"""

import re
from collections.abc import Callable, Mapping
from dataclasses import fields, is_dataclass, replace
from itertools import pairwise
from pathlib import Path
from typing import Any, Final

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tests.unit.analysis.builders import fixture, golden_input
from tests.unit.printed import PLAIN_STEPS, partial_status
from tests.unit.printed import given as printed_given
from tests.unit.report import tx_table
from unifiwifioptimizer.adapters.unifi import parse
from unifiwifioptimizer.analysis.site_analyzer import analyze_site
from unifiwifioptimizer.app.use_cases import SiteOverview, SitesOverview, SiteSummary
from unifiwifioptimizer.domain.analysis import ChannelPlanMethod
from unifiwifioptimizer.domain.commands import PROGRAM
from unifiwifioptimizer.domain.models import Band, FieldProblem, Site, UnparsableDevice
from unifiwifioptimizer.domain.report import (
    BandChannelPlan,
    ChannelAssignment,
    ChannelPlanStatus,
    CheckResult,
    CheckStatus,
    SiteReport,
)
from unifiwifioptimizer.domain.run_status import RunVerdict
from unifiwifioptimizer.domain.scan import ScanFailureKind, TrustStepContext
from unifiwifioptimizer.report import text
from unifiwifioptimizer.report.safe_text import REPORT_MARKS, cell_width, fit_cells
from unifiwifioptimizer.report.text import (
    HEADER_LABEL,
    LABEL,
    NAME,
    STATUS_MARK,
    WIDTH,
    WLAN_ROW_LABEL,
    Row,
    Sentence,
    render_overview,
    render_problems,
    render_report,
    render_site,
    render_sites,
)

LIMIT: Final = 80
# The exit code of the golden site, whose band came back empty.
PARTIAL_EXIT: Final = 6
GOLDEN: Final = Path(__file__).parents[2] / "fixtures" / "golden"
# Lines that may be wider than the limit because they hold one unbreakable token wider than the room: none.
ALLOWED_OVERRUNS: Final[frozenset[str]] = frozenset()

REPORT = analyze_site(golden_input())
EXTENDED = analyze_site(replace(golden_input(), extended=True))


def overview_of(report: SiteReport) -> str:
    return render_overview(report, steps=PLAIN_STEPS, status=partial_status(report), exit_code=PARTIAL_EXIT)


def details_of(report: SiteReport) -> str:
    return render_report(report, steps=PLAIN_STEPS, status=partial_status(report), exit_code=PARTIAL_EXIT)


def overruns(output: str) -> set[str]:
    return {line for line in output.splitlines() if cell_width(line) > LIMIT}


def start_index(line: str, column: int) -> int:
    """The index of the character that starts at terminal cell `column` of `line`."""
    used = 0
    for index, char in enumerate(line):
        if used == column:
            return index
        used += cell_width(char)
    raise AssertionError(f"no character starts at cell {column}: {line!r}")


def assert_value_starts_at(line: str, column: int) -> None:
    """`line` is a `Row` whose value starts at terminal cell `column`, after a blank."""
    assert isinstance(line, Row), type(line)
    assert line.column == column, line
    index = start_index(line, column)
    assert line[index - 1] == " " and line[index] != " ", line


def indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def block(output: str, opener: str) -> list[str]:
    """The line that starts with `opener` and the lines under it that are indented deeper than it."""
    lines = output.splitlines()
    start = next(index for index, line in enumerate(lines) if line.startswith(opener))
    end = start + 1
    while end < len(lines) and lines[end].strip() and indent_of(lines[end]) > indent_of(lines[start]):
        end += 1
    return lines[start:end]


# --- goldens and the width ---------------------------------------------------------------------------------------

GOLDENS: Final[dict[str, Callable[[], str]]] = {
    "run_overview.txt": lambda: overview_of(REPORT),
    "run_default.txt": lambda: details_of(REPORT),
    "run_overview_extended.txt": lambda: overview_of(EXTENDED),
}


def test_a_printed_command_with_a_long_option_is_the_one_line_that_overruns_the_exit_row() -> None:
    status = replace(
        partial_status(REPORT),
        verdict=RunVerdict.NO_VERIFIABLE_AP,
        no_verifiable_ap=True,
        host_key_failures={ScanFailureKind.HOST_KEY_UNKNOWN: 2},
    )
    steps = TrustStepContext(gate_ran=False, commands=printed_given(config_file="/etc/uwo/" + "c" * 40 + ".yaml"))
    printed = render_overview(REPORT, steps=steps, status=status, exit_code=5)
    command = steps.commands.trust_host_keys(REPORT.site_id)
    assert command in printed
    assert overruns(printed) == {line for line in printed.splitlines() if command in line}


def test_the_report_width_is_80_cells() -> None:
    assert WIDTH == LIMIT


@pytest.mark.parametrize("golden", sorted(GOLDENS))
def test_no_golden_line_is_wider_than_80_cells(golden: str) -> None:
    assert overruns((GOLDEN / golden).read_text(encoding="utf-8")) == ALLOWED_OVERRUNS


@pytest.mark.parametrize("golden", sorted(GOLDENS))
def test_no_line_the_renderer_prints_for_the_golden_input_is_wider_than_80_cells(golden: str) -> None:
    assert overruns(GOLDENS[golden]()) == ALLOWED_OVERRUNS


# --- fixtures with East Asian wide names -------------------------------------------------------------------------

SITE_ID = "拠点 東京 本社 事務所 管理用 一覧"
SITE_NAME = "東京 本社 事務所 ネットワーク 管理"
WLAN = "来客用 無線 ネットワーク"
NETWORK = "社内 ネットワーク"
NARROW_AP = "玄関 受付"
OVERFLOWING_AP = "接入点接入点接入点 二号"
# Two names of 25 code points that shorten to the same 24-code-point label, so both labels carry the MAC suffix.
COLLIDING = ("拡张" * 12 + "甲", "拡张" * 12 + "乙")
RENAMES = {
    "AP-1": NARROW_AP,
    "AP-2": OVERFLOWING_AP,
    "AP-3": "接入点 三号",
    "AP-4": "接入点 四号",
    "SSID-1": WLAN,
    "Site-1": SITE_NAME,
    "Network-1": NETWORK,
}


def renamed(node: Any, names: Mapping[str, str]) -> Any:
    """`node` with every occurrence of a key of `names` inside any string replaced, through dataclasses, tuples,
    frozensets and mappings."""
    if type(node) is str:
        for old, new in names.items():
            node = node.replace(old, new)
        return node
    if is_dataclass(node) and not isinstance(node, type):
        return replace(node, **{f.name: renamed(getattr(node, f.name), names) for f in fields(node) if f.init})
    if isinstance(node, tuple):
        return tuple(renamed(item, names) for item in node)
    if isinstance(node, frozenset):
        return frozenset(renamed(item, names) for item in node)
    if isinstance(node, Mapping):
        return {renamed(key, names): renamed(value, names) for key, value in node.items()}
    return node


def wide(report: SiteReport) -> SiteReport:
    wide_report: SiteReport = renamed(report, RENAMES)
    labels = (NARROW_AP, OVERFLOWING_AP, *COLLIDING)
    return replace(
        wide_report,
        site_id=SITE_ID,
        aps=tuple(replace(ap, name=label) for ap, label in zip(wide_report.aps, labels, strict=True)),
    )


WIDE = wide(REPORT)
WIDE_EXTENDED = wide(EXTENDED)
WIDE_RENDERS: Final[dict[str, Callable[[], str]]] = {
    "overview": lambda: overview_of(WIDE),
    "details": lambda: details_of(WIDE),
    "extended overview": lambda: overview_of(WIDE_EXTENDED),
}
# What the collision suffix makes of the second pair of access points: 23 wide characters, an ellipsis, a blank and the
# last five characters of the MAC in brackets.
COLLIDED_LABELS = tuple(f"{name[:23]}… [{ap.mac[-5:]}]" for name, ap in zip(COLLIDING, WIDE.aps[2:], strict=True))


@pytest.mark.parametrize("render", sorted(WIDE_RENDERS))
def test_wide_names_never_push_a_line_past_80_cells(render: str) -> None:
    assert overruns(WIDE_RENDERS[render]()) == ALLOWED_OVERRUNS


@pytest.mark.parametrize("render", sorted(WIDE_RENDERS))
def test_a_wide_wlan_title_folds_by_cells_under_its_value_column(render: str) -> None:
    assert block(WIDE_RENDERS[render](), "  WLAN       ") == [
        f"  WLAN       {WLAN}  (profile Standard)  → network 社内",
        f"{' ' * 13}ネットワーク, VLAN 40",
    ]


@pytest.mark.parametrize("render", sorted(WIDE_RENDERS))
def test_a_wide_site_row_folds_by_cells_under_its_value_column(render: str) -> None:
    folded = block(WIDE_RENDERS[render](), "  Site       ")
    assert [indent_of(line) for line in folded[1:]] == [13]
    assert " ".join(" ".join(folded).split()) == f"Site {SITE_ID} ({SITE_NAME})"


def test_a_collided_wide_label_is_55_cells_and_differs_by_its_suffix() -> None:
    assert [cell_width(label) for label in COLLIDED_LABELS] == [55, 55]
    assert COLLIDED_LABELS[0] != COLLIDED_LABELS[1]


@pytest.mark.parametrize("render", sorted(WIDE_RENDERS))
def test_the_transmit_power_table_holds_wide_labels_whole_within_80_cells(render: str) -> None:
    rows = tx_table.section(WIDE_RENDERS[render]())
    assert max(cell_width(row) for row in rows) <= LIMIT
    label_lines = [row[tx_table.FIRST_COLUMN :] for row in rows if row[text.TX_INDENT] != " "]
    assert label_lines.count(OVERFLOWING_AP) == 2
    assert [label_lines.count(label) for label in COLLIDED_LABELS] == [2, 2]


@pytest.mark.parametrize("render", sorted(WIDE_RENDERS))
def test_a_wide_label_that_fits_the_column_pads_by_cells(render: str) -> None:
    inline = [
        row for row in tx_table.section(WIDE_RENDERS[render]()) if row[tx_table.FIRST_COLUMN :].startswith(NARROW_AP)
    ]
    assert len(inline) == 2
    starts = []
    for row in inline:
        band = re.search(r"(2\.4|5) GHz", row)
        assert band is not None
        starts.append(cell_width(row[: band.start()]))
    assert starts == [tx_table.STARTS[1]] * 2


# --- sites, site, problems ---------------------------------------------------------------------------------------

ID_CELLS: Final = 20
NAME_CELLS: Final = 24
COUNT_START: Final = 2 + ID_CELLS + 2 + NAME_CELLS + 2


def listed(site_id: str, description: str, count: int = 4, unparsable: int = 0) -> SiteSummary:
    return SiteSummary(
        site=Site(id=site_id, description=description, hidden_id=None, device_count=None),
        access_point_count=count,
        unparsable_count=unparsable,
    )


CUT_ID = f"  {'拠' * 9}…   "
CUT_NAME = f"{'名' * 11}…   "
SITES_ROWS: Final[list[tuple[SiteSummary, str]]] = [
    (listed("default", "Site-1"), f"  {'default':<20}  {'Site-1':<24}  4"),
    (listed("", ""), f"  {'':<20}  {'':<24}  4"),
    (listed("拠" * 10, "名" * 12), f"  {'拠' * 10}  {'名' * 12}  4"),
    (listed("拠" * 30, "名" * 30), f"{CUT_ID}{CUT_NAME}4"),
    (listed("拠" * 11, "名" * 13), f"{CUT_ID}{CUT_NAME}4"),
    (listed("i" * 21, "n" * 25), f"  {'i' * 19}…  {'n' * 23}…  4"),
    (listed("default", "Site-1", unparsable=3), f"  {'default':<20}  {'Site-1':<24}  4 (+3 unparsable)"),
    (
        listed("default", "Site-1", count=123456, unparsable=654321),
        f"  {'default':<20}  {'Site-1':<24}  123456 (+654321 unparsable)",
    ),
]


@pytest.mark.parametrize(("summary", "row"), SITES_ROWS, ids=[f"row {index}" for index in range(len(SITES_ROWS))])
def test_a_sites_row_pads_id_and_name_to_exact_cell_columns(summary: SiteSummary, row: str) -> None:
    printed = render_sites(SitesOverview(sites=(summary,), problems=())).splitlines()
    assert printed[2] == row
    assert cell_width(row) <= LIMIT


def test_every_sites_row_starts_its_count_at_the_same_cell() -> None:
    summaries = tuple(summary for summary, _ in SITES_ROWS)
    printed = render_sites(SitesOverview(sites=summaries, problems=())).splitlines()
    assert cell_width(printed[1].removesuffix("Access Points")) == COUNT_START
    for summary, row in zip(summaries, printed[2 : 2 + len(summaries)], strict=True):
        count = str(summary.access_point_count)
        if summary.unparsable_count:
            count += f" (+{summary.unparsable_count} unparsable)"
        assert row.endswith(count)
        assert cell_width(row.removesuffix(count)) == COUNT_START


def test_the_sites_header_names_its_columns_at_the_cells_of_the_rows() -> None:
    header = render_sites(SitesOverview(sites=(), problems=())).splitlines()[1]
    assert cell_width(header[: header.index("Site Name")]) == 2 + ID_CELLS + 2
    assert cell_width(header[: header.index("Access Points")]) == COUNT_START


def site_overview(**changes: Any) -> SiteOverview:
    devices = parse.parse_devices(fixture("stat_device.json"))
    wlans = parse.parse_wlans(fixture("list_wlanconf.json"))
    base: dict[str, Any] = {
        "site": Site(id="default", description="Site-1", hidden_id="default", device_count=11),
        "wlans": wlans.items[:1],
        "access_points": devices.access_points[:1],
        "unparsable_devices": (),
        "mgmt": None,
        "problems": (),
    }
    return SiteOverview(**{**base, **changes})


SITE_WORDS = "東京 本社 事務所 ネットワーク 管理用 サイト 一覧 運用 設定 全域 拠点 追加"


def test_the_site_header_rows_fold_under_the_value_column() -> None:
    site = Site(id=SITE_WORDS, description=SITE_WORDS, hidden_id=None, device_count=None)
    printed = render_site(site_overview(site=site)).splitlines()
    first = "東京 本社 事務所 ネットワーク 管理用 サイト 一覧 運用 設定 全域"
    assert printed[1:5] == [
        f"  Site ID:   {first}",
        f"{' ' * 13}拠点 追加",
        f"  Site Name: {first}",
        f"{' ' * 13}拠点 追加",
    ]


def test_a_wide_wlan_name_folds_with_a_hanging_indent() -> None:
    words = " ".join(["無線ネット"] * 9)
    wlan = replace(parse.parse_wlans(fixture("list_wlanconf.json")).items[0], name=words, enabled=True)
    printed = render_site(site_overview(wlans=(wlan,))).splitlines()
    folded = block("\n".join(printed), f"    {words.split()[0]}")
    assert len(folded) > 1
    assert max(cell_width(line) for line in folded) <= LIMIT
    assert [indent_of(line) for line in folded[1:]] == [6] * (len(folded) - 1)
    assert " ".join(" ".join(folded).split()) == f"{words} (enabled)"


def test_a_wide_access_point_line_folds_by_cells_with_a_hanging_indent() -> None:
    name = "接入点 事務所 北棟 三階"
    ap = replace(parse.parse_devices(fixture("stat_device.json")).access_points[0], name=name)
    printed = render_site(site_overview(access_points=(ap,))).splitlines()
    start = printed.index("  Access Points:") + 1
    assert printed[start : start + 2] == [
        f"    {name} (UAL6, 02:00:00:00:00:04) 2.4 GHz ch auto/20 MHz,",
        "      5 GHz ch auto/80 MHz",
    ]


def test_an_unparsable_device_line_folds_with_a_hanging_indent() -> None:
    reason = " ".join(["detail"] * 30)
    device = UnparsableDevice(mac=None, name="接入点 事務所", reason=reason)
    printed = render_site(site_overview(access_points=(), unparsable_devices=(device,))).splitlines()
    folded = block("\n".join(printed), "    接入点 事務所: not usable")
    assert [indent_of(line) for line in folded[1:]] == [6] * (len(folded) - 1)
    assert max(cell_width(line) for line in folded) <= LIMIT
    assert " ".join(" ".join(folded).split()) == f"接入点 事務所: not usable ({reason})"
    assert len(folded) == 4


def test_the_site_view_never_prints_a_line_past_80_cells() -> None:
    site = Site(id=SITE_WORDS, description=SITE_WORDS, hidden_id=None, device_count=None)
    wlan = replace(
        parse.parse_wlans(fixture("list_wlanconf.json")).items[0], name=" ".join(["無線ネット"] * 9), enabled=True
    )
    ap = replace(parse.parse_devices(fixture("stat_device.json")).access_points[0], name="接入点 事務所 北棟 三階")
    device = UnparsableDevice(mac=None, name="接入点 事務所", reason=" ".join(["detail"] * 30))
    problem = FieldProblem("$.data[0].x", " ".join(["alpha"] * 170) + " abcd")
    overview = site_overview(
        site=site, wlans=(wlan,), access_points=(ap,), unparsable_devices=(device,), problems=(problem,)
    )
    assert overruns(render_site(overview)) == ALLOWED_OVERRUNS


def test_a_1024_character_problem_folds_with_a_hanging_indent() -> None:
    message = " ".join(["alpha"] * 170) + " abcd"
    assert len(message) == 1024
    printed = render_problems((FieldProblem("$.data[0].x", message),))
    assert printed.endswith("\n\n")
    assert printed.splitlines()[:-1] == [
        "  Note: 1 controller field(s) could not be used:",
        "    $.data[0].x:" + " alpha" * 10,
        *["      " + " ".join(["alpha"] * 12)] * 13,
        "      " + " ".join(["alpha"] * 4 + ["abcd"]),
    ]


def test_the_problem_list_stops_at_twenty_rows_and_the_cap_line_fits() -> None:
    message = " ".join(["alpha"] * 170) + " abcd"
    problems = tuple(FieldProblem(f"$.data[{index}].x", message) for index in range(25))
    printed = render_problems(problems)
    lines = printed.rstrip("\n").splitlines()
    assert overruns(printed) == ALLOWED_OVERRUNS
    assert [line.split(":")[0] for line in lines if line.startswith("    $.data[")] == [
        f"    $.data[{index}].x" for index in range(20)
    ]
    assert lines[0] == "  Note: 25 controller field(s) could not be used:"
    assert lines[-1] == "    ... and 5 more"
    assert printed.endswith("\n\n")


# --- _fold --------------------------------------------------------------------------------------------------------


VALUE_43 = "    ✓ " + "Label".ljust(36) + " "


@pytest.mark.parametrize(
    ("line", "width", "folded"),
    [
        pytest.param("  aaa bbb ccc ddd", 11, "  aaa bbb\n    ccc ddd", id="plain line, indent plus two"),
        pytest.param(Row("  Key: aaa bbb ccc", 7), 12, "  Key: aaa\n       bbb\n       ccc", id="row, its column"),
        pytest.param(Sentence("   aaa bbb ccc"), 9, "   aaa\n   bbb\n   ccc", id="sentence, its own indent"),
        pytest.param(
            Row(VALUE_43 + "word " * 12 + "end", 43),
            80,
            VALUE_43 + "word " * 6 + "word\n" + " " * 43 + "word " * 5 + "end",
            id="row with a column past the middle of 80",
        ),
        pytest.param("  あい うえ おか", 12, "  あい うえ\n    おか", id="wide characters take two cells"),
        pytest.param("short", 80, "short", id="a line that fits"),
    ],
)
def test_fold_wraps_greedily_by_cells_and_hangs_by_kind_of_line(line: str, width: int, folded: str) -> None:
    assert text._fold(line, width) == folded


def test_a_word_wider_than_the_room_stays_whole_and_only_its_line_overruns() -> None:
    word = "x" * 40
    row = Row(VALUE_43 + "ab " + word + " cd ef", 43)
    assert text._fold(row, LIMIT).split("\n") == [VALUE_43 + "ab", " " * 43 + word, " " * 43 + "cd ef"]
    assert text._fold("  aa " + "x" * 30 + " bb cc", 20) == "  aa\n    " + "x" * 30 + "\n    bb cc"


def test_a_first_word_wider_than_the_room_keeps_the_indent_of_its_line() -> None:
    word = "x" * 70
    assert text._fold("    " + word + " tail", 60) == "    " + word + "\n      tail"
    assert text._fold(Row("  Key: " + word + " tail", 7), 60) == "  Key:\n       " + word + "\n       tail"


@pytest.mark.parametrize("mark", sorted(REPORT_MARKS))
def test_fold_never_starts_a_continuation_line_with_a_report_mark(mark: str) -> None:
    assert text._fold(f"  aaaa bbbb {mark} cccc", 11) == f"  aaaa\n    bbbb {mark}\n    cccc"


@pytest.mark.parametrize("mark", sorted(REPORT_MARKS))
def test_fold_keeps_a_mark_with_the_word_before_it_through_any_blank_run(mark: str) -> None:
    assert text._fold(f"  aaaa bbbb \u00a0 {mark} cccc", 11) == f"  aaaa\n    bbbb \u00a0 {mark}\n    cccc"


def test_fold_never_breaks_a_command_the_report_prints_for_pasting() -> None:
    span = f"`{PROGRAM} run --config 'a b'`"
    assert cell_width(span) == 39
    assert text._fold(f"  aaaa bbbb {span} cc", 30) == f"  aaaa bbbb\n    {span}\n    cc"


def test_fold_breaks_a_backticked_text_that_does_not_start_with_the_program() -> None:
    assert text._fold("  aaaa bbbb `other run config 'a b'` cc", 30) == "  aaaa bbbb `other run config\n    'a b'` cc"


@pytest.mark.parametrize("width", [30, LIMIT, 100])
def test_fold_leaves_a_line_of_exactly_the_width_and_folds_one_cell_more(width: int) -> None:
    tail = width - len("  word word word ")
    line = "  word word word " + "x" * tail
    assert cell_width(line) == width
    assert text._fold(line, width) == line
    assert text._fold(line + "x", width) == "  word word word\n    " + "x" * (tail + 1)


def test_fold_folds_a_line_that_is_short_in_characters_and_wide_in_cells() -> None:
    line = "  " + " ".join(["東京"] * 21)
    assert len(line) < LIMIT < cell_width(line)
    assert text._fold(line, LIMIT) == "  " + " ".join(["東京"] * 15) + "\n    " + " ".join(["東京"] * 6)


def test_fold_leaves_a_line_that_is_long_in_characters_and_narrow_in_cells() -> None:
    accent = "e\u0301"
    line = "  " + " ".join([f"w{accent}rd"] * 15)
    assert len(line) > LIMIT > cell_width(line)
    assert text._fold(line, LIMIT) == line


# --- cell_width and fit_cells ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "cells"),
    [
        ("", 0),
        ("abc", 3),
        ("\u0301", 0),
        ("e\u0301", 1),
        ("a\u0301\u0302b", 2),
        ("あ", 2),
        ("\uff21", 2),
        ("한", 2),
        ("😀", 2),
        ("ｱ", 1),
        ("あe\u0301", 3),
        ("✓→━", 3),
    ],
)
def test_cell_width_counts_combining_marks_none_and_wide_characters_two(value: str, cells: int) -> None:
    assert cell_width(value) == cells


@pytest.mark.parametrize(
    ("value", "budget", "kept"),
    [
        ("abcdef", 3, "abc"),
        ("abc", 10, "abc"),
        ("abc", 3, "abc"),
        ("あいう", 4, "あい"),
        ("あいう", 5, "あい"),
        ("あいう", 6, "あいう"),
        ("aあ", 2, "a"),
        ("aあ", 3, "aあ"),
        ("e\u0301x", 1, "e\u0301"),
        ("e\u0301x", 2, "e\u0301x"),
        ("", 5, ""),
        ("abc", 0, ""),
        ("あ", 0, ""),
        ("あ", 1, ""),
    ],
)
def test_fit_cells_keeps_the_longest_start_and_leaves_out_a_wide_character_that_would_cross(
    value: str, budget: int, kept: str
) -> None:
    assert fit_cells(value, budget) == kept


@given(st.text(alphabet="aあ\u0301b語", max_size=30), st.integers(min_value=0, max_value=40))
def test_fit_cells_is_the_longest_prefix_within_the_budget(value: str, budget: int) -> None:
    kept = fit_cells(value, budget)
    assert value.startswith(kept)
    assert cell_width(kept) <= budget
    assert kept == value or cell_width(value[: len(kept) + 1]) > budget


# --- every column row hands _fold a Row with its column ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("make", "column"),
    [
        pytest.param(lambda: text._labeled("Site", "value"), 2 + HEADER_LABEL + 1, id="labeled"),
        pytest.param(lambda: text._setting("Cell edge:", "value"), 2 + LABEL + 1, id="setting"),
        pytest.param(
            lambda: text._item("✓", "Transmit Power", "value", NAME), 4 + 2 + NAME + 1, id="item, narrow label"
        ),
        pytest.param(
            lambda: text._item("✓", "Transmit Power", "value", LABEL), 4 + 2 + LABEL + 1, id="item, wide label"
        ),
        pytest.param(lambda: text._row("·", "Channel Width", "value"), 4 + 2 + LABEL + 1, id="row"),
        pytest.param(lambda: text._band_row("Channel", "value"), 6 + NAME + 1, id="band row"),
    ],
)
def test_a_value_row_producer_returns_a_row_with_the_cell_where_its_value_starts(
    make: Callable[[], Row], column: int
) -> None:
    row = make()
    assert_value_starts_at(row, column)
    assert row.endswith(" value")
    assert len(row) - len("value") == column


@pytest.mark.parametrize(
    ("status", "value"),
    [
        (CheckStatus.PASSED, "A"),
        (CheckStatus.FAILED, "E (currently A)"),
        (CheckStatus.INCOMPLETE, "d"),
        (CheckStatus.NOT_EVALUABLE, "d"),
        (CheckStatus.NOT_APPLICABLE, "A (not applicable: d)"),
        (CheckStatus.NOT_PRESCRIBED, "A (not set by profile: d)"),
    ],
)
def test_a_check_line_is_a_row_whose_value_starts_at_its_label_column(status: CheckStatus, value: str) -> None:
    check = CheckResult(code="zzz_code", subject="s", status=status, detail="d", expected="E", actual="A")
    first = text._check_line(check)[0]
    assert_value_starts_at(first, 4 + 2 + WLAN_ROW_LABEL + 1)
    assert first == f"    {STATUS_MARK[status]} {'zzz code':<{WLAN_ROW_LABEL}} {value}"


def test_a_check_line_with_further_reasons_keeps_its_column_for_the_whole_value() -> None:
    check = CheckResult(code="zzz_code", subject="s", status=CheckStatus.PASSED, detail="d", expected="E", actual="A")
    first = text._check_line(check, hints_only=True, more_reasons=2)[0]
    assert_value_starts_at(first, 43)
    assert first.endswith(" A (+2 more: --details)")


def test_the_site_header_rows_are_rows_at_the_header_column() -> None:
    lines = text._site_header(REPORT)
    assert_value_starts_at(lines[1], 13)
    assert_value_starts_at(lines[2], 13)
    assert lines[1] == "  Site       default  (Site-1)"
    assert lines[2] == f"  Report     2026-10-12T20:00+00:00, {PROGRAM} 0.5.0"


def test_every_environment_row_is_a_row_at_the_setting_column_and_the_note_continues_under_it() -> None:
    lines = text._environment(REPORT)
    column = 2 + LABEL + 1
    rows = [line for line in lines if isinstance(line, Row)]
    assert [line[:column].strip() for line in rows] == [
        "Path-loss model:",
        "Cell edge:",
        "Target RSSI @ neighbor 2.4 GHz:",
        "Target RSSI @ neighbor 5 GHz:",
        "Minimum RSSI:",
        "Roaming trigger bounds:",
        "Scan passes:",
    ]
    for row in rows:
        assert_value_starts_at(row, column)
    notes = [line for line in lines if isinstance(line, Sentence)]
    assert [indent_of(note) for note in notes] == [column]
    assert notes[0].lstrip().startswith("Ubiquiti recommends it")
    assert [line for line in lines if not isinstance(line, Row | Sentence)] == [
        text.RULE,
        "  Environment",
        text.RULE,
        "",
        "",
    ]


def test_the_overview_band_rows_are_rows_at_the_row_column() -> None:
    rows = [line for line in text._overview_band(REPORT.aps[0].bands[0], None, None) if isinstance(line, Row)]
    assert [line[: 4 + 2 + LABEL + 1].split(None, 1)[1].strip() for line in rows] == [
        "Channel Width",
        "Channel",
        "Minimum RSSI",
    ]
    for row in rows:
        assert_value_starts_at(row, 4 + 2 + LABEL + 1)


def channel_plan(status: ChannelPlanStatus) -> BandChannelPlan:
    return BandChannelPlan(
        band=Band.GHZ_5,
        status=status,
        reason=None,
        method=ChannelPlanMethod.EXACT,
        assignments=(),
        own_conflicts_before=None,
        own_conflicts_after=None,
        own_pressure_before=None,
        own_pressure_after=None,
        foreign_overlaps_before=None,
        foreign_overlaps_after=None,
        data_gaps=(),
    )


def assigned(current: int, proposed: int) -> ChannelAssignment:
    return ChannelAssignment(ap="AP-1", current=current, proposed=proposed, width_mhz=80)


CHANNEL_BRANCHES: Final = [
    pytest.param(None, None, id="no plan"),
    pytest.param(ChannelPlanStatus.UNAVAILABLE, None, id="plan unavailable"),
    pytest.param(ChannelPlanStatus.NO_IMPROVEMENT, None, id="no improvement"),
    pytest.param(ChannelPlanStatus.RECOMMENDED, None, id="not in the plan"),
    pytest.param(ChannelPlanStatus.RECOMMENDED, (44, 100), id="moved"),
    pytest.param(ChannelPlanStatus.RECOMMENDED, (44, 44), id="kept"),
]


@pytest.mark.parametrize("auto", [False, True], ids=["fixed channel", "automatic channel"])
@pytest.mark.parametrize(("status", "move"), CHANNEL_BRANCHES)
def test_every_branch_of_the_overview_channel_row_is_a_row_at_the_row_column(
    status: ChannelPlanStatus | None, move: tuple[int, int] | None, auto: bool
) -> None:
    band = replace(REPORT.aps[0].bands[1], channel=44, channel_auto=auto)
    plan = channel_plan(status) if status is not None else None
    row = text._overview_channel(band, plan, assigned(*move) if move is not None else None)
    assert_value_starts_at(row, 4 + 2 + LABEL + 1)


def test_a_folded_channel_change_row_continues_under_its_value_column() -> None:
    band = replace(REPORT.aps[0].bands[1], channel=44, channel_auto=True)
    row = text._overview_channel(band, channel_plan(ChannelPlanStatus.RECOMMENDED), assigned(44, 100))
    folded = text._fold(row, 60).splitlines()
    assert len(folded) > 1
    assert [indent_of(line) for line in folded[1:]] == [4 + 2 + LABEL + 1] * (len(folded) - 1)


# --- a break never parts a number from its unit or a pair from its separator ------------------------------------


@pytest.mark.parametrize("unit", ["dBm", "dB", "dBi", "MHz", "GHz", "Mbps", "%", "s"])
def test_a_fold_keeps_a_number_with_its_unit(unit: str) -> None:
    line = f"  aaaaaaaaaa bbbbbbb 24 {unit}"
    assert text._fold(line, 23) == f"  aaaaaaaaaa bbbbbbb\n    24 {unit}"


def test_a_fold_may_still_break_before_a_word_that_only_starts_like_a_unit() -> None:
    assert text._fold("  aaaaaaaaaa bbbbbbb 24 dBmx", 23) == "  aaaaaaaaaa bbbbbbb 24\n    dBmx"


def test_a_fold_may_still_break_before_a_word_that_starts_like_a_unit_and_goes_on_in_another_script() -> None:
    assert text._fold("  aaaaaaaaaa bbbbbbb 4 sé", 23) == "  aaaaaaaaaa bbbbbbb 4\n    sé"


def test_a_fold_may_still_break_before_a_unit_that_does_not_follow_a_number() -> None:
    assert text._fold("  aaaaaaaaaa bbbbbbb cc dBm", 23) == "  aaaaaaaaaa bbbbbbb cc\n    dBm"


def test_a_fold_may_still_break_after_a_slash_that_ends_a_word() -> None:
    assert text._fold("  aaaaaaaaaa bbbbbbb and/ cc", 25) == "  aaaaaaaaaa bbbbbbb and/\n    cc"


def test_a_fold_keeps_the_slash_of_a_pair_at_the_start_of_the_continuation() -> None:
    assert text._fold("  aaaaaaaaaa bbbbbbb AP-3 / AP-4", 28) == "  aaaaaaaaaa bbbbbbb AP-3\n    / AP-4"


def test_a_long_chain_of_pairs_still_folds_within_the_width() -> None:
    chain = ", ".join(f"AP-{n} / AP-{n + 1}" for n in range(1, 12))
    folded = text._fold(f"  {chain}", 40).splitlines()
    assert len(folded) > 3 and all(cell_width(line) <= 40 for line in folded)
    assert not any(line.endswith(" /") for line in folded)


@pytest.mark.parametrize("golden", sorted(GOLDENS))
def test_no_line_of_a_golden_ends_between_a_number_and_its_unit_or_on_a_slash(golden: str) -> None:
    lines = GOLDENS[golden]().splitlines()
    unit = re.compile(r"(?:dBm|dBi|dB|MHz|GHz|Mbps|%|s)(?!\w)")
    for before, after in pairwise(lines):
        assert not before.endswith(" /"), before
        assert not (before[-1:].isdigit() and unit.match(after.lstrip())), (before, after)


def test_the_details_band_rows_are_rows_at_the_item_column() -> None:
    rows = [line for line in text._band(REPORT.aps[0].bands[1]) if isinstance(line, Row)]
    assert [line[: 4 + 2 + NAME].split(None, 1)[1].strip() for line in rows] == ["Transmit Power", "Minimum RSSI"]
    for row in rows:
        assert_value_starts_at(row, 4 + 2 + NAME + 1)


def test_a_neighbor_row_without_a_reading_is_a_row_at_the_value_column_of_the_table() -> None:
    missing = [line for ap in REPORT.aps for band in ap.bands for line in text._band(band) if " — (" in line]
    assert len(missing) == 2
    for row in missing:
        assert_value_starts_at(row, 2 + NAME + 2)
        assert row.endswith(" — (not sighted)")


NEIGHBOR_VALUE_COLUMN: Final = 2 + NAME + 2
NEIGHBOR_ROW_END: Final = NEIGHBOR_VALUE_COLUMN + text.RSSI_COLUMN + text.READINGS_COLUMN + 2 + text.DIFF_COLUMN


def neighbor_table(report: SiteReport, ap_name: str, band_label: str) -> list[str]:
    """The neighbor rows of one band of the details report, under the title row of the table."""
    band = next(b for ap in report.aps if ap.name == ap_name for b in ap.bands if b.band.label == band_label)
    lines = text._band(band)
    start = next(index for index, line in enumerate(lines) if line.startswith("  Neighbor AP:"))
    return lines[start + 1 : lines.index("", start)]


@pytest.mark.parametrize(
    "peer",
    [
        pytest.param("AP-2", id="a narrow name"),
        pytest.param("玄関 受付", id="a wide name within the column"),
        pytest.param("接" * (NAME // 2), id="a wide name that takes the column exactly"),
    ],
)
def test_a_neighbor_row_pads_its_name_by_cells(peer: str) -> None:
    (row,) = neighbor_table(renamed(REPORT, {"AP-2": peer}), "AP-1", "2.4 GHz")
    assert row[: start_index(row, NEIGHBOR_VALUE_COLUMN)] == f"  {peer}{' ' * (NAME - cell_width(peer))}  "
    assert row[start_index(row, NEIGHBOR_VALUE_COLUMN) :].startswith("-70 dBm ")
    assert cell_width(row) == NEIGHBOR_ROW_END and row.endswith("-12 dB")


def test_a_neighbor_name_wider_than_its_column_stands_whole_on_its_own_line_over_its_readings() -> None:
    peer = "接" * NAME
    report = renamed(REPORT, {"AP-2": peer})
    name_line, row = neighbor_table(report, "AP-1", "2.4 GHz")
    assert name_line == f"  {peer}"
    assert row == " " * NEIGHBOR_VALUE_COLUMN + neighbor_table(REPORT, "AP-1", "2.4 GHz")[0][NEIGHBOR_VALUE_COLUMN:]
    assert overruns(details_of(report)) == ALLOWED_OVERRUNS


def test_a_neighbor_without_a_reading_and_a_name_wider_than_its_column_keeps_the_value_column() -> None:
    peer = "接" * NAME
    name_line, row = neighbor_table(renamed(REPORT, {"AP-4": peer}), "AP-3", "5 GHz")[-2:]
    assert name_line == f"  {peer}"
    assert_value_starts_at(row, NEIGHBOR_VALUE_COLUMN)
    assert row == " " * NEIGHBOR_VALUE_COLUMN + "— (not sighted)"


def test_the_setup_band_rows_are_rows_at_the_band_row_column() -> None:
    rows = [line for line in text._ap_setup(EXTENDED) if isinstance(line, Row)]
    assert rows
    for row in rows:
        assert_value_starts_at(row, 6 + NAME + 1)
    assert {row[: 6 + NAME].strip() for row in rows} == {"Channel", "Minimum RSSI"}


def rows_folded_by(render: Callable[[], str], monkeypatch: pytest.MonkeyPatch) -> list[Row]:
    seen: list[Row] = []
    real = text._fold

    def spy(line: str, width: int) -> str:
        if isinstance(line, Row):
            seen.append(line)
        return real(line, width)

    monkeypatch.setattr(text, "_fold", spy)
    render()
    return seen


@pytest.mark.parametrize(
    ("render", "columns"),
    [
        pytest.param(lambda: overview_of(REPORT), {13, 41, 43}, id="overview"),
        pytest.param(lambda: overview_of(EXTENDED), {13, 41, 43}, id="extended overview"),
        pytest.param(lambda: details_of(REPORT), {13, 31, 28, 37, 43}, id="details"),
    ],
)
def test_every_column_row_the_report_hands_fold_starts_its_value_at_its_column(
    render: Callable[[], str], columns: set[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = rows_folded_by(render, monkeypatch)
    assert {row.column for row in rows} == columns
    for row in rows:
        assert_value_starts_at(row, row.column)


@pytest.mark.parametrize("golden", sorted(GOLDENS))
def test_the_longest_unbreakable_word_of_a_value_text_fits_the_value_area(
    golden: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Words are the blank-separated words of the golden's value texts; a number glued to its unit is two words here,
    and a glued pair is short enough not to change the result."""
    rows = rows_folded_by(GOLDENS[golden], monkeypatch)
    assert rows
    for row in rows:
        word = max(row[start_index(row, row.column) :].split(), key=cell_width)
        assert cell_width(word) <= LIMIT - row.column, (word, row)


def test_both_site_header_prefixes_end_at_the_site_value_column() -> None:
    assert len(text.SITE_ID_PREFIX) == len(text.SITE_NAME_PREFIX) == text.SITE_VALUE_COLUMN


def test_the_site_view_hands_fold_rows_at_the_site_value_column(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = rows_folded_by(lambda: render_site(site_overview()), monkeypatch)
    assert [row.strip() for row in rows] == ["Site ID:   default", "Site Name: Site-1"]
    for row in rows:
        assert_value_starts_at(row, text.SITE_VALUE_COLUMN)


@pytest.mark.parametrize("render", sorted(GOLDENS))
def test_every_folded_column_row_continues_under_its_column(render: str, monkeypatch: pytest.MonkeyPatch) -> None:
    folded: list[tuple[Row, str]] = []
    real = text._fold

    def spy(line: str, width: int) -> str:
        result = real(line, width)
        if isinstance(line, Row):
            folded.append((line, result))
        return result

    monkeypatch.setattr(text, "_fold", spy)
    GOLDENS[render]()
    continued = [(row, out.splitlines()[1:]) for row, out in folded if "\n" in out]
    assert continued
    for row, rest in continued:
        assert [indent_of(line) for line in rest] == [row.column] * len(rest)


# --- the legend rule ------------------------------------------------------------------------------------------------


def test_packed_continues_under_its_own_value_column_by_cells() -> None:
    items = ["a" * 24, "b" * 24, "c" * 24, "d" * 24]
    assert text._packed("Key:", items) == [
        f"  Key: {items[0]}, {items[1]},",
        f"{' ' * 7}{items[2]}, {items[3]}",
    ]


def test_packed_counts_wide_items_by_cells() -> None:
    items = ["あ" * 20] * 3
    assert text._packed("Key:", items) == [
        f"  Key: {items[0]},",
        f"{' ' * 7}{items[1]},",
        f"{' ' * 7}{items[2]}",
    ]


def test_packed_never_leaves_the_label_line_empty_for_an_item_wider_than_the_line() -> None:
    assert text._packed("Key:", ["x" * 100, "y"]) == [f"  Key: {'x' * 100},", f"{' ' * 7}y"]


def legend_groups(lines: list[str]) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in lines:
        if line.startswith("  ") and line[2] != " ":
            current = groups.setdefault(line.split(":")[0].strip(), [])
        elif not line.strip():
            current = None
        if current is not None:
            current.append(line)
    return groups


@pytest.mark.parametrize("details", [False, True])
def test_every_legend_line_continues_under_the_value_of_its_label_within_80_cells(details: bool) -> None:
    groups = legend_groups(text._legend(details=details))
    assert set(groups) == ({"Marks", "Neighbor table", "Terms"} if details else {"Marks", "Terms"})
    for label, lines in groups.items():
        assert max(cell_width(line) for line in lines) <= LIMIT
        assert [indent_of(line) for line in lines[1:]] == [2 + len(f"{label}:") + 1] * (len(lines) - 1)
        assert lines[0].startswith(f"  {label}: ")
    assert all(len(groups[label]) > 1 for label in ("Marks", "Terms"))


def test_the_legend_keeps_every_item_when_it_folds() -> None:
    printed = " ".join(" ".join(text._legend(details=True)).split())
    for mark, meaning in text.MARK_MEANING.items():
        assert f"{meaning} {mark}" in printed
    for short, long in text.GLOSSARY.items():
        assert f"{short} {long}" in printed
