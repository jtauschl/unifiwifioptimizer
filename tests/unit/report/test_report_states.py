"""What the default report says for each state in which the evidence is missing, empty or skipped: the exact rows,
because a phrase check passes for any other wrong wording."""

from collections.abc import Callable
from dataclasses import replace

import pytest

from tests.unit.analysis.builders import (
    ap_named,
    band_scan,
    golden_input,
    scan_pass,
    with_ap,
    with_radio,
    with_stats,
    without_stats,
)
from tests.unit.printed import PLAIN_STATUS, PLAIN_STEPS
from tests.unit.report import tx_table
from unifiwifioptimizer.analysis.inputs import SiteAnalysisInput
from unifiwifioptimizer.analysis.site_analyzer import analyze_site
from unifiwifioptimizer.domain.analysis import BandTxOutcome
from unifiwifioptimizer.domain.models import Band
from unifiwifioptimizer.domain.report import ScanState
from unifiwifioptimizer.domain.scan import BandScanStatus, NoScanConfigured, SiteScan
from unifiwifioptimizer.report.text import EVIDENCE_HINT, MISSING_PRECONDITION, render_overview, render_report

MIN_RSSI = "Minimum RSSI"
CLEAN_OVERVIEW_RESULT = f"No changes recommended in the available data; see Data quality. {EVIDENCE_HINT}"


def overview_lines(inp: SiteAnalysisInput) -> list[str]:
    return render_overview(
        analyze_site(inp), width=None, steps=PLAIN_STEPS, status=PLAIN_STATUS, exit_code=0
    ).splitlines()


def min_rssi_row(inp: SiteAnalysisInput, ap: str, band: Band) -> str:
    """The `Minimum RSSI` row of one band of one access point in the overview, with its wait line."""
    lines = overview_lines(inp)
    start = next(i for i, line in enumerate(lines) if line.startswith("  AP ") and line.split()[1] == ap)
    section = lines[start:]
    first = section.index(f"  {band.label}")
    row = next(i for i in range(first + 1, len(section)) if section[i][6:].startswith(MIN_RSSI))
    end = row + 1
    while section[end].startswith("        "):
        end += 1
    return "\n".join(section[row:end])


def table_text(inp: SiteAnalysisInput) -> str:
    return render_overview(analyze_site(inp), width=None, steps=PLAIN_STEPS, status=PLAIN_STATUS, exit_code=0)


def tx_state(inp: SiteAnalysisInput, ap: str, band: Band) -> tuple[list[str], str]:
    """The cells and the note of one row of the site-wide transmit-power table."""
    return tx_table.entries(table_text(inp))[(ap, band.label)]


def with_two_failed_scans(inp: SiteAnalysisInput) -> SiteAnalysisInput:
    assert isinstance(inp.scan, SiteScan)
    failed = tuple(scan_pass(two=band_scan(Band.GHZ_2, (), BandScanStatus.FAILED)) for _ in range(3))
    scans = tuple(replace(s, passes=failed) if s.ap_name in ("AP-1", "AP-2") else s for s in inp.scan.scans)
    return replace(inp, scan=replace(inp.scan, scans=scans))


def with_changed_radio(inp: SiteAnalysisInput, ap: str, band: Band, **overrides: object) -> SiteAnalysisInput:
    changed = with_radio(ap_named(inp.snapshot, ap), band, **overrides)
    return replace(inp, snapshot=with_ap(inp.snapshot, changed))


def without_neighbor_pairs(inp: SiteAnalysisInput) -> SiteAnalysisInput:
    return replace(inp, scan=NoScanConfigured(), neighbors={})


def in_dfs_check(inp: SiteAnalysisInput) -> SiteAnalysisInput:
    waiting = with_stats(ap_named(inp.snapshot, "AP-2"), Band.GHZ_5, state="DFS_WAIT")
    return replace(inp, snapshot=with_ap(inp.snapshot, waiting))


def outside_the_pairs(inp: SiteAnalysisInput) -> SiteAnalysisInput:
    return replace(inp, neighbors={"AP-1": frozenset({"AP-2"}), "AP-2": frozenset({"AP-3"})})


def peer_without_the_band(inp: SiteAnalysisInput) -> SiteAnalysisInput:
    five_only = replace(
        ap_named(inp.snapshot, "AP-4"),
        radios=tuple(r for r in ap_named(inp.snapshot, "AP-4").radios if r.band is Band.GHZ_5),
    )
    return replace(inp, snapshot=with_ap(inp.snapshot, five_only), neighbors={"AP-3": frozenset({"AP-4"})})


def without_effective_power(inp: SiteAnalysisInput, ap: str = "AP-3") -> SiteAnalysisInput:
    stats = with_stats(ap_named(inp.snapshot, ap), Band.GHZ_2, observed_tx_dbm=None)
    return replace(inp, snapshot=with_ap(inp.snapshot, stats))


NONE = "none"
POWER_VALUES = "the controller's power values are missing or not usable"
POWER_NOT_USABLE = "the controller's power is not usable (see the Transmit Power table)"
# (state, how to build it, access point, band, table cells, note under the row, minimum-RSSI row)
# The cells are mode, set, effective, EIRP, target and target EIRP.
CASES: list[tuple[str, Callable[[SiteAnalysisInput], SiteAnalysisInput], str, Band, list[str], str, str]] = [
    (
        "scan skipped",
        lambda inp: golden_input(skip_scan=True),
        "AP-1",
        Band.GHZ_2,
        ["Auto", NONE, "17 dBm", "20 dBm", NONE, NONE],
        "no scan ran",
        "disabled; no scan ran",
    ),
    (
        "no neighbor pairs",
        without_neighbor_pairs,
        "AP-1",
        Band.GHZ_2,
        ["Auto", NONE, "17 dBm", "20 dBm", NONE, NONE],
        "no configured neighbor on this band",
        "disabled; no configured neighbor on this band",
    ),
    (
        "access point outside the pairs",
        outside_the_pairs,
        "AP-4",
        Band.GHZ_2,
        ["Custom", "10 dBm", "10 dBm", "14 dBm", NONE, NONE],
        "no configured neighbor on this band",
        "disabled; no configured neighbor on this band",
    ),
    (
        "peer without a radio on the band",
        peer_without_the_band,
        "AP-3",
        Band.GHZ_2,
        ["Custom", "11 dBm", "11 dBm", "14 dBm", NONE, NONE],
        "no configured neighbor on this band",
        "disabled; no configured neighbor on this band",
    ),
    (
        "radio in its DFS availability check",
        in_dfs_check,
        "AP-2",
        Band.GHZ_5,
        ["Custom", "24 dBm", "18 dBm", "23 dBm", NONE, NONE],
        "radio in its DFS channel availability check",
        "disabled; radio in its DFS channel availability check",
    ),
    (
        "power values missing (row 4)",
        lambda inp: with_changed_radio(inp, "AP-3", Band.GHZ_2, max_tx_dbm=None),
        "AP-3",
        Band.GHZ_2,
        ["Custom", "11 dBm", "11 dBm", "14 dBm", NONE, NONE],
        POWER_VALUES,
        "disabled (if enabled: -75 dBm on the uplink)",
    ),
    (
        "no effective power, neighbors present",
        without_effective_power,
        "AP-3",
        Band.GHZ_2,
        ["Custom", "11 dBm", NONE, NONE, NONE, NONE],
        POWER_VALUES,
        "disabled; the controller reports no effective power",
    ),
    (
        "no effective power, outside the pairs: the missing neighbor is named first",
        lambda inp: without_effective_power(outside_the_pairs(inp), "AP-4"),
        "AP-4",
        Band.GHZ_2,
        ["Custom", "10 dBm", NONE, NONE, NONE, NONE],
        POWER_VALUES,
        "disabled; no configured neighbor on this band",
    ),
    (
        "no neighbor could be evaluated (row 7)",
        with_two_failed_scans,
        "AP-1",
        Band.GHZ_2,
        ["Auto", NONE, "17 dBm", "20 dBm", NONE, NONE],
        "no configured neighbor could be evaluated",
        "disabled (if enabled: -81 dBm on the uplink)",
    ),
]


@pytest.mark.parametrize(
    ("state", "build", "ap", "band", "cells", "note", "min_value"), CASES, ids=[case[0] for case in CASES]
)
def test_a_band_without_a_recommendation_states_what_it_lacks_and_the_minimum_rssi_state_it_has(
    state: str,
    build: Callable[[SiteAnalysisInput], SiteAnalysisInput],
    ap: str,
    band: Band,
    cells: list[str],
    note: str,
    min_value: str,
) -> None:
    inp = build(golden_input())
    assert tx_state(inp, ap, band) == (cells, note), state
    assert min_rssi_row(inp, ap, band) == f"    · {MIN_RSSI:<34} {min_value}", state


def test_every_outcome_that_can_reach_a_band_row_without_a_recommendation_has_its_precondition_text() -> None:
    # `OFFLINE` is the one outcome without a text: an offline access point reports no bands.
    expected = {o for o in BandTxOutcome if not o.carries_recommendation} - {BandTxOutcome.OFFLINE}
    assert set(MISSING_PRECONDITION) == expected


def test_an_offline_access_point_carries_no_bands() -> None:
    inp = golden_input()
    offline = replace(ap_named(inp.snapshot, "AP-2"), state_code=0)
    report = analyze_site(replace(inp, snapshot=with_ap(inp.snapshot, offline)))
    assert next(ap for ap in report.aps if ap.name == "AP-2").bands == ()


def test_a_site_without_neighbor_pairs_says_that_no_scan_ran_and_never_a_clean_verdict() -> None:
    inp = replace(without_neighbor_pairs(golden_input()), wlan_profiles={})
    assert analyze_site(inp).scan.state is ScanState.NOT_CONFIGURED
    text = "\n".join(overview_lines(inp))
    assert "    No scan ran: RF recommendations need neighbor pairs (docs/WALKTHROUGH.md section 3)." in text
    assert "0/0" not in text and "AP beacon readings" not in text
    assert "  No changes recommended in the available data; see Data quality." in text
    assert "Scan passes:                       no scan configured" in render_report(
        analyze_site(inp), width=None, steps=PLAIN_STEPS, status=PLAIN_STATUS, exit_code=0
    )


def test_a_scanning_site_that_scanned_nobody_names_why_instead_of_a_pass_ratio() -> None:
    inp = golden_input()
    ghosts = replace(
        inp,
        neighbors={"Ghost-1": frozenset({"Ghost-2"})},
        scan=SiteScan(site_id="default", scans=(), unknown_names=("Ghost-1", "Ghost-2")),
    )
    text = "\n".join(overview_lines(ghosts))
    assert "    No access point was scanned (2 absent from the controller)." in text
    assert "0/0" not in text and "AP beacon readings" not in text


def test_a_minimum_rssi_that_the_controller_enabled_without_a_value_is_named_as_that() -> None:
    inp = with_changed_radio(golden_input(), "AP-2", Band.GHZ_2, min_rssi_enabled=True, min_rssi_dbm=None)
    assert min_rssi_row(inp, "AP-2", Band.GHZ_2) == (
        f"    ✗ {MIN_RSSI:<34} enabled, set -70 dBm (the controller sent no value)\n"
        "        provisional: re-run after the transmit-power changes are applied"
    )


def test_a_confirmed_minimum_rssi_below_a_pending_power_change_is_marked_provisional() -> None:
    inp = with_changed_radio(golden_input(), "AP-2", Band.GHZ_2, min_rssi_enabled=True, min_rssi_dbm=-70)
    assert min_rssi_row(inp, "AP-2", Band.GHZ_2) == (
        f"    ✓ {MIN_RSSI:<34} enabled, -70 dBm\n"
        "        provisional: re-run after the transmit-power changes are applied"
    )


def test_an_empty_band_scan_names_what_it_removes_and_the_neighbor_whose_verdict_leans_on_an_estimate() -> None:
    lines = overview_lines(golden_input())
    assert (
        "    * AP-4 2.4 GHz: the scan saw nothing on this band, so its readings of its neighbors and its channel "
        "evidence are missing; restart the radio or the access point to restore it [AP-3]"
    ) in lines
    # AP-4's own power change stands on AP-3's measurement and carries no wait line.
    cells, note = tx_state(golden_input(), "AP-4", Band.GHZ_2)
    assert cells[4] != NONE and "provisional" not in note


def test_a_radio_that_reports_no_channel_says_so_instead_of_auto() -> None:
    inp = golden_input()
    silent = without_stats(ap_named(inp.snapshot, "AP-3"), Band.GHZ_2)
    inp = replace(inp, snapshot=with_ap(inp.snapshot, silent))
    lines = overview_lines(inp)
    section = lines[next(i for i, line in enumerate(lines) if line.startswith("  AP ") and line.split()[1] == "AP-3") :]
    assert next(line for line in section if line.startswith("    · Channel  ")) == (
        "    · Channel                            unavailable"
    )
    details = render_report(analyze_site(inp), width=None, steps=PLAIN_STEPS, status=PLAIN_STATUS, exit_code=0)
    assert "  2.4 GHz  (channel unavailable, width n/a, TX n/a (configured 11 dBm))" in details


def details_text(inp: SiteAnalysisInput) -> str:
    return render_report(
        analyze_site(replace(inp, extended=True)), width=None, steps=PLAIN_STEPS, status=PLAIN_STATUS, exit_code=0
    )


def setup_rows(text: str) -> list[str]:
    """The `Minimum RSSI` rows of the AP setup view (`--details` with `--extended`)."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if "AP setup" in line)
    return [line.strip() for line in lines[start:] if line.strip().startswith(MIN_RSSI)]


def offline(inp: SiteAnalysisInput, *names: str) -> SiteAnalysisInput:
    snapshot = inp.snapshot
    for name in names:
        snapshot = with_ap(snapshot, replace(ap_named(snapshot, name), state_code=0))
    return replace(inp, snapshot=snapshot)


def result_row(lines: list[str]) -> str:
    prefix = "  Result     "
    return next(line.removeprefix(prefix) for line in lines if line.startswith(prefix))


def test_the_details_report_states_the_same_missing_preconditions_as_the_overview() -> None:
    text = details_text(in_dfs_check(golden_input()))
    assert tx_table.entries(text)[("AP-2", "5 GHz")] == (
        ["Custom", "24 dBm", "18 dBm", "23 dBm", NONE, NONE],
        "radio in its DFS channel availability check",
    )
    assert "Minimum RSSI             disabled; radio in its DFS channel availability check" in setup_rows(text)
    silent = with_changed_radio(
        without_neighbor_pairs(golden_input()), "AP-2", Band.GHZ_2, min_rssi_enabled=True, min_rssi_dbm=None
    )
    text = details_text(silent)
    assert tx_table.entries(text)[("AP-2", "2.4 GHz")] == (
        ["Custom", "6 dBm", "6 dBm", "10 dBm", NONE, NONE],
        "no configured neighbor on this band",
    )
    assert "Minimum RSSI             enabled, value not sent; no configured neighbor on this band" in setup_rows(text)


def test_a_scanning_site_that_scanned_nobody_never_ends_in_a_clean_verdict() -> None:
    nobody = SiteScan(site_id="default", scans=(), unknown_names=())
    inp = replace(offline(golden_input(), "AP-1", "AP-2", "AP-3", "AP-4"), wlan_profiles={}, scan=nobody)
    lines = overview_lines(inp)
    assert "    No access point was scanned (4 offline)." in lines
    assert result_row(lines) == CLEAN_OVERVIEW_RESULT


def test_only_the_configured_access_points_count_as_offline_when_nobody_was_scanned() -> None:
    nobody = SiteScan(site_id="default", scans=(), unknown_names=())
    inp = replace(
        offline(golden_input(), "AP-1", "AP-2", "AP-3", "AP-4"),
        wlan_profiles={},
        neighbors={"AP-3": frozenset({"AP-4"})},
        scan=nobody,
    )
    assert "    No access point was scanned (2 offline)." in overview_lines(inp)


def test_a_band_row_without_a_recommendation_alone_qualifies_the_verdict() -> None:
    inp = replace(without_neighbor_pairs(golden_input()), wlan_profiles={})
    report = analyze_site(inp)
    scanned = replace(report, scan=replace(report.scan, state=ScanState.SCANNED, scanned=("AP-1",)))
    text = render_overview(scanned, width=None, steps=PLAIN_STEPS, status=PLAIN_STATUS, exit_code=0).splitlines()
    assert result_row(text) == CLEAN_OVERVIEW_RESULT


def test_the_verdict_is_qualified_under_no_scan_and_in_the_details_result_too() -> None:
    skipped = replace(golden_input(skip_scan=True), wlan_profiles={})
    assert result_row(overview_lines(skipped)) == CLEAN_OVERVIEW_RESULT
    details = render_report(
        analyze_site(replace(without_neighbor_pairs(golden_input()), wlan_profiles={})),
        width=None,
        steps=PLAIN_STEPS,
        status=PLAIN_STATUS,
        exit_code=0,
    )
    assert result_row(details.splitlines()) == "No changes recommended in the available data."


def test_a_site_without_pairs_says_in_its_notes_that_no_pair_is_configured() -> None:
    lines = overview_lines(replace(without_neighbor_pairs(golden_input()), wlan_profiles={}))
    assert "    · Neighbor RF was not evaluated: no neighbor pair is configured." in lines


def test_a_target_without_a_known_antenna_gain_shows_no_eirp_for_the_target() -> None:
    inp = with_changed_radio(golden_input(), "AP-2", Band.GHZ_2, antenna_gain_dbi=None)
    assert tx_state(inp, "AP-2", Band.GHZ_2) == (
        ["Custom", "6 dBm", "6 dBm", NONE, "10 dBm", NONE],
        "headroom unverified, see the note below the table",
    )


@pytest.mark.parametrize(
    ("status", "cause"),
    [
        (BandScanStatus.FAILED, "every scan attempt on this band failed"),
        (BandScanStatus.NO_RADIO, "the access point found no scan interface for this band"),
    ],
)
def test_a_failed_band_scan_names_what_it_removes_and_the_neighbors_like_an_empty_one(
    status: BandScanStatus, cause: str
) -> None:
    inp = golden_input()
    assert isinstance(inp.scan, SiteScan)
    broken = tuple(scan_pass(two=band_scan(Band.GHZ_2, (), status)) for _ in range(3))
    scans = tuple(replace(s, passes=broken) if s.ap_name == "AP-1" else s for s in inp.scan.scans)
    lines = overview_lines(replace(inp, scan=replace(inp.scan, scans=scans)))
    assert (
        f"    * AP-1 2.4 GHz: {cause}, so its readings of its neighbors and its channel evidence are missing [AP-2]"
    ) in lines


def test_a_check_incomplete_for_another_cause_does_not_swallow_the_targets_reasons() -> None:
    inp = golden_input()
    wlans = tuple(
        replace(w, roaming_assistant_na_enabled=None) if w.name == "SSID-1" else w for w in inp.snapshot.wlans
    )
    older = replace(inp, snapshot=replace(inp.snapshot, wlans=wlans))
    overview = "\n".join(overview_lines(older))
    assert "older API without roaming_assistant_na_*" in overview and "more: --details" not in overview
    details = render_report(analyze_site(older), width=None, steps=PLAIN_STEPS, status=PLAIN_STATUS, exit_code=0)
    assert "AP-3: no reading of neighbor AP-4 (not sighted)" in details


# AP-3 2.4 GHz is Custom at 11 dBm with the range 6 to 23 dBm and 3 dBi.
UNUSABLE_POWERS: list[tuple[str, int, dict[str, object], str]] = [
    ("zero with a minimum of 0", 0, {"min_tx_dbm": 0}, "the controller reports 0 dBm, which is no transmit power"),
    ("below the minimum", 1, {}, "the controller reports 1 dBm, outside the setting range 6 to 23 dBm"),
    ("above the maximum", 29, {}, "the controller reports 29 dBm, outside the setting range 6 to 23 dBm"),
]


def with_observed_power(
    inp: SiteAnalysisInput, ap: str, band: Band, observed: int, **radio: object
) -> SiteAnalysisInput:
    changed = with_stats(with_radio(ap_named(inp.snapshot, ap), band, **radio), band, observed_tx_dbm=observed)
    return replace(inp, snapshot=with_ap(inp.snapshot, changed))


@pytest.mark.parametrize(
    ("state", "observed", "radio", "message"), UNUSABLE_POWERS, ids=[case[0] for case in UNUSABLE_POWERS]
)
def test_the_overview_says_that_a_sent_power_is_not_usable_and_derives_nothing_from_it(
    state: str, observed: int, radio: dict[str, object], message: str
) -> None:
    inp = with_observed_power(golden_input(), "AP-3", Band.GHZ_2, observed, **radio)
    cells = ["Custom", "11 dBm", f"{observed} dBm", NONE, NONE, NONE]
    assert tx_state(inp, "AP-3", Band.GHZ_2) == (cells, POWER_VALUES), state
    assert min_rssi_row(inp, "AP-3", Band.GHZ_2) == f"    · {MIN_RSSI:<34} disabled; {POWER_NOT_USABLE}", state


@pytest.mark.parametrize(
    ("state", "observed", "radio", "message"), UNUSABLE_POWERS, ids=[case[0] for case in UNUSABLE_POWERS]
)
def test_the_details_report_says_the_same_and_prints_no_regulatory_cap_for_it(
    state: str, observed: int, radio: dict[str, object], message: str
) -> None:
    text = details_text(with_observed_power(golden_input(), "AP-3", Band.GHZ_2, observed, **radio))
    cells = ["Custom", "11 dBm", f"{observed} dBm", NONE, NONE, NONE]
    assert tx_table.entries(text)[("AP-3", "2.4 GHz")] == (cells, POWER_VALUES), state
    assert f"Minimum RSSI             disabled; {POWER_NOT_USABLE}" in setup_rows(text), state
    (line,) = [ln for ln in text.splitlines() if f"TX {observed} dBm (configured 11 dBm" in ln]
    assert line.startswith("  2.4 GHz  (channel 6, ") and "regulatory cap" not in line, state
    assert f"  * {message}" in text.splitlines(), state


def test_a_radio_without_a_scan_shows_no_eirp_for_a_power_above_its_maximum() -> None:
    inp = with_observed_power(golden_input(skip_scan=True), "AP-1", Band.GHZ_2, 29)
    assert tx_state(inp, "AP-1", Band.GHZ_2) == (["Auto", NONE, "29 dBm", NONE, NONE, NONE], "no scan ran")
