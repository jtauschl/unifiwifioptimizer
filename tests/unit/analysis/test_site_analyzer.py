"""The site analyzer end to end on the anonymized site: ordering, offline and unparsable access points, the
scan-status findings and partial reasons, the pending count, the mesh guard, the roaming seam."""

from collections import Counter
from dataclasses import replace

import pytest

from unifiwifioptimizer.analysis.inputs import SiteAnalysisInput
from unifiwifioptimizer.analysis.site_analyzer import _band_scan_findings, analyze_site, ap_order, mesh_roles
from unifiwifioptimizer.domain.analysis import (
    BandTxOutcome,
    MissingReason,
    NeighborMarker,
    PartialReason,
    ReadingSource,
    WlanRoamingStatus,
)
from unifiwifioptimizer.domain.models import Band, ClientSighting, FieldProblem, UnparsableDevice
from unifiwifioptimizer.domain.report import (
    TX_POWER,
    NeighborRow,
    Recommendation,
    RecommendationKind,
    ScanState,
    Severity,
    SiteReport,
)
from unifiwifioptimizer.domain.scan import BandScanStatus, ScanFailure, ScanFailureKind, ScanPass, SiteScan
from unifiwifioptimizer.rf.constants import MIN_RSSI_MAX_DBM, MIN_RSSI_MIN_DBM
from unifiwifioptimizer.rf.settings import RfSettings

from .builders import (
    ap_named,
    band_scan,
    fixture,
    fixture_snapshot,
    golden_input,
    hears,
    reading,
    scan_pass,
    site_scan,
    with_ap,
    with_radio,
    with_stats,
)
from .test_roaming_targets import groups_wlan, with_groups

GOLDEN = analyze_site(golden_input())


def codes(findings) -> list[str]:  # type: ignore[no-untyped-def]
    return [f.code for f in findings]


def statuses(report: SiteReport) -> Counter[str]:
    return Counter(band.outcome.value for ap in report.aps for band in ap.bands)


def band_of(report, ap: str, band: Band):  # type: ignore[no-untyped-def]
    return next(b for a in report.aps for b in a.bands if a.name == ap and b.band is band)


def test_each_evaluated_wlan_names_its_network_and_a_wlan_without_a_known_network_names_none() -> None:
    assert {(e.wlan, e.network, e.vlan) for e in GOLDEN.compliance.evaluations} == {
        ("SSID-1", "Network-1", 40),
        ("SSID-2", "Network-1", 40),
        ("SSID-3", "Network-1", 40),
    }
    snap = golden_input().snapshot
    unknown = replace(snap, networks=())
    dangling = replace(snap, wlans=tuple(replace(w, network_id=None) for w in snap.wlans))
    for variant in (unknown, dangling):
        report = analyze_site(replace(golden_input(), snapshot=variant))
        assert {(e.network, e.vlan) for e in report.compliance.evaluations} == {(None, None)}


def test_access_points_come_in_configuration_order_then_the_rest() -> None:
    assert ap_order({"AP-3": frozenset({"AP-4"}), "AP-1": frozenset({"AP-2"})}, fixture_snapshot()) == [
        "AP-3",
        "AP-4",
        "AP-1",
        "AP-2",
    ]
    assert [ap.name for ap in GOLDEN.aps] == ["AP-1", "AP-2", "AP-3", "AP-4"]
    assert (
        all(ap.configured for ap in GOLDEN.aps)
        and GOLDEN.site_id == "default"
        and GOLDEN.scan.state is ScanState.SCANNED
    )


def test_the_golden_site_outcomes_and_counts_are_pinned() -> None:
    # AP-1 2.4 GHz: auto at 17 dBm, heard at -70 → inside the Residential corridor (-73..-67): confirmed.
    one_2g = band_of(GOLDEN, "AP-1", Band.GHZ_2)
    assert (
        one_2g.outcome is BandTxOutcome.IN_CORRIDOR and one_2g.recommendations[0].kind is RecommendationKind.CONFIRMED
    )
    assert one_2g.recommendations[0].current_mode is not None and one_2g.neighbors[0].samples == 3
    # AP-3 5 GHz: AP-4 missed both ways, radio at its configured maximum 23 → coverage gap, held.
    three_5g = band_of(GOLDEN, "AP-3", Band.GHZ_5)
    assert three_5g.outcome is BandTxOutcome.NO_SIGHTING and "coverage_gap" in codes(three_5g.findings)
    assert three_5g.recommendations[0].kind is RecommendationKind.HELD
    # AP-4 2.4 GHz: own scan empty in every pass → restart suggested, partial; AP-3 at AP-4 is a scan reason.
    four_2g = band_of(GOLDEN, "AP-4", Band.GHZ_2)
    assert "radio_restart_suggested" in codes(four_2g.findings)
    three_2g = band_of(GOLDEN, "AP-3", Band.GHZ_2)
    at_four = next(row for row in three_2g.neighbors if row.peer == "AP-4")
    assert at_four.reason is MissingReason.PEER_SCAN_EMPTY and at_four.source is ReadingSource.RECIPROCITY
    assert GOLDEN.partial_reasons == (PartialReason.BAND_EMPTY,) and GOLDEN.partial
    assert statuses(GOLDEN) == Counter(
        {"in_corridor": 1, "raise_to_maximum": 1, "out_of_corridor": 3, "coverage_gap": 1, "no_sighting": 2}
    )
    # Disabled Min RSSI never counts as a change; the pending count is the TX changes alone.
    assert all(r.kind is RecommendationKind.CONDITIONAL for r in GOLDEN.recommendations if r.setting == "min_rssi")
    assert GOLDEN.pending_tx_changes == sum(
        1 for r in GOLDEN.recommendations if r.setting == "tx_power" and r.is_change
    )
    assert GOLDEN.pending_tx_changes == 4 and GOLDEN.has_changes
    assert GOLDEN.verifiable_ap_count == 4 and GOLDEN.host_key_failed_ap_count == 0


def test_the_roaming_seam_feeds_the_compliance_check_and_flags_pending_tx() -> None:
    by_wlan = {r.wlan: r for r in GOLDEN.roaming}
    assert set(by_wlan) == {"SSID-1", "SSID-2", "SSID-3", "SSID-4", "SSID-5"}
    main = by_wlan["SSID-1"]
    # Every WLAN is on `all`: AP-3 has no 5 GHz value (AP-4 both-way miss) → incomplete, no threshold.
    assert main.status is WlanRoamingStatus.INCOMPLETE and main.threshold_dbm is None
    assert main.tx_change_pending is True
    roaming_check = next(
        c
        for e in GOLDEN.compliance.evaluations
        if e.wlan == "SSID-1"
        for c in e.checks
        if c.code == "roaming_assistant"
    )
    assert roaming_check.status.value == "incomplete"


def test_an_offline_access_point_gets_one_line_no_bands_and_explains_its_neighbors_misses() -> None:
    inp = golden_input()
    offline = with_ap(inp.snapshot, replace(ap_named(inp.snapshot, "AP-2"), state_code=0))
    problems = (
        FieldProblem(
            "$.data[3].radio_table_stats[0].channel",
            "expected an integer",
            "stat/device",
            ap_named(inp.snapshot, "AP-2").mac,
        ),
        FieldProblem("$.data[3].x", "bad", "stat/device", ap_named(inp.snapshot, "AP-2").mac),
        FieldProblem(
            "$.data[5].radio_table_stats[0].channel",
            "expected an integer",
            "stat/device",
            ap_named(inp.snapshot, "AP-3").mac,
        ),
    )
    # An offline access point is not scanned (`build_targets` leaves it out), so its scan entry is absent too.
    assert isinstance(inp.scan, SiteScan)
    scan = replace(inp.scan, scans=tuple(s for s in inp.scan.scans if s.ap_name != "AP-2"))
    report = analyze_site(replace(inp, snapshot=replace(offline, problems=problems), scan=scan))
    two = next(ap for ap in report.aps if ap.name == "AP-2")
    assert two.bands == () and codes(two.findings) == ["ap_offline"] and two.findings[0].severity is Severity.WARNING
    assert PartialReason.SCAN_FAILED not in report.partial_reasons
    # Only the offline AP's stats problems are dropped; its other problem and the connected AP's stay.
    assert [p.path for p in report.field_problems] == ["$.data[3].x", "$.data[5].radio_table_stats[0].channel"]
    one_2g = band_of(report, "AP-1", Band.GHZ_2)
    (row,) = one_2g.neighbors
    assert row.reason is MissingReason.PEER_OFFLINE and one_2g.outcome is BandTxOutcome.NO_EVALUABLE_NEIGHBOR
    assert "peers_not_evaluated" in codes(one_2g.findings)


def test_other_states_and_missing_states_are_analyzed_normally() -> None:
    inp = golden_input()
    upgrading = with_ap(inp.snapshot, replace(ap_named(inp.snapshot, "AP-2"), state_code=4))
    report = analyze_site(replace(inp, snapshot=upgrading))
    two = next(ap for ap in report.aps if ap.name == "AP-2")
    assert two.bands != () and "ap_state" in codes(two.findings) and "4" in two.findings[0].message
    absent = with_ap(inp.snapshot, replace(ap_named(inp.snapshot, "AP-2"), state_code=None))
    two_absent = next(ap for ap in analyze_site(replace(inp, snapshot=absent)).aps if ap.name == "AP-2")
    assert two_absent.bands != () and "ap_state" not in codes(two_absent.findings)


def test_unparsable_and_unknown_access_points_are_partial_and_named_once() -> None:
    inp = golden_input()
    snap = replace(
        inp.snapshot,
        unparsable_devices=(UnparsableDevice(mac="02:00:00:00:00:77", name="Ghost", reason="$.data[9].ip: missing"),),
    )
    report = analyze_site(
        replace(inp, snapshot=snap, neighbors={**inp.neighbors, "AP-4": frozenset({"Ghost", "Phantom"})})
    )
    site_codes = codes(report.site_findings)
    assert site_codes.count("ap_unparsable") == 1 and site_codes.count("ap_not_found") == 1
    assert next(f for f in report.site_findings if f.code == "ap_not_found").subject == "Phantom"
    assert set(report.partial_reasons) == {
        PartialReason.AP_UNPARSABLE,
        PartialReason.AP_NOT_FOUND,
        PartialReason.BAND_EMPTY,
    }
    assert report.scan.unknown_names == ("Phantom",)


def test_dfs_wait_skips_the_band_with_an_info_and_the_peers_miss_is_explained() -> None:
    inp = golden_input()
    waiting = with_ap(
        inp.snapshot,
        with_stats(ap_named(inp.snapshot, "AP-2"), Band.GHZ_5, state="DFS_WAIT", channel=120, width_mhz=20),
    )
    report = analyze_site(replace(inp, snapshot=waiting))
    two_5g = band_of(report, "AP-2", Band.GHZ_5)
    assert (
        two_5g.outcome is BandTxOutcome.DFS_WAIT
        # The channel was moved onto 120 for the test, which the channel analysis reports as well.
        and codes(two_5g.findings) == ["dfs_cac", "channel_moved"]
        and "600 s" in two_5g.findings[0].message
    )
    assert two_5g.recommendations == ()
    # AP-2's own rows explain its misses by its own check; its neighbors still hold their measured readings.
    assert [(row.peer, row.rssi_dbm, row.reason) for row in two_5g.neighbors] == [
        ("AP-1", None, MissingReason.SELF_DFS_WAIT),
        ("AP-3", None, MissingReason.SELF_DFS_WAIT),
    ]
    at_one = next(row for row in band_of(report, "AP-1", Band.GHZ_5).neighbors if row.peer == "AP-2")
    assert at_one.rssi_dbm == -72 and at_one.reason is None


def test_scan_failures_make_the_run_partial_and_count_verifiable_access_points() -> None:
    inp = golden_input()
    assert isinstance(inp.scan, SiteScan)
    scans = list(inp.scan.scans)
    host_key = replace(scans[0], passes=(ScanFailure(kind=ScanFailureKind.HOST_KEY_UNKNOWN, detail="no key"),) * 3)
    timeout = replace(scans[1], passes=(ScanFailure(kind=ScanFailureKind.TIMEOUT, detail="slow"), *scans[1].passes[1:]))
    report = analyze_site(replace(inp, scan=replace(inp.scan, scans=(host_key, timeout, *scans[2:]))))
    one = next(ap for ap in report.aps if ap.name == "AP-1")
    assert "scan_failed" in codes(one.findings) and PartialReason.SCAN_FAILED in report.partial_reasons
    two = next(ap for ap in report.aps if ap.name == "AP-2")
    assert "scan_partial" in codes(two.findings)
    assert report.verifiable_ap_count == 3 and report.host_key_failed_ap_count == 1
    assert (
        report.scan.failures_by_ap["AP-1"] == (ScanFailureKind.HOST_KEY_UNKNOWN,) * 3
        and report.scan.successes_by_ap["AP-2"] == 2
    )


def test_one_pass_that_reached_authentication_verifies_the_access_point_despite_a_timeout() -> None:
    inp = golden_input()
    assert isinstance(inp.scan, SiteScan)
    scans = list(inp.scan.scans)
    mixed = replace(
        scans[0],
        passes=(
            ScanFailure(kind=ScanFailureKind.TIMEOUT, detail="slow"),
            ScanFailure(kind=ScanFailureKind.AUTHENTICATION, detail="denied"),
            ScanFailure(kind=ScanFailureKind.AUTHENTICATION, detail="denied"),
        ),
    )
    mismatched = [
        replace(s, passes=(ScanFailure(kind=ScanFailureKind.HOST_KEY_MISMATCH, detail="changed"),) * 3)
        for s in scans[1:]
    ]
    report = analyze_site(replace(inp, scan=replace(inp.scan, scans=(mixed, *mismatched))))
    # AP-1's host key matched before the authentication failed: verified; the other three are host-key failures.
    assert report.verifiable_ap_count == 1 and report.host_key_failed_ap_count == 3
    assert report.partial_reasons == (PartialReason.SCAN_FAILED,)


@pytest.mark.parametrize(
    ("status", "reason", "message"),
    [
        (BandScanStatus.FAILED, PartialReason.BAND_FAILED, "every scan attempt on this band failed"),
        (BandScanStatus.INTERFACE_DOWN, PartialReason.INTERFACE_DOWN, "`scan_interface_toggle` is off"),
        (BandScanStatus.NO_RADIO, PartialReason.BAND_FAILED, "found no scan interface for this band"),
    ],
)
def test_a_failed_down_or_missing_scan_interface_is_a_partial_result_with_its_own_line(
    status: BandScanStatus, reason: PartialReason, message: str
) -> None:
    inp = golden_input()
    assert isinstance(inp.scan, SiteScan)
    broken = tuple(scan_pass(two=band_scan(Band.GHZ_2, (), status)) for _ in range(3))
    scans = tuple(replace(s, passes=broken) if s.ap_name == "AP-1" else s for s in inp.scan.scans)
    report = analyze_site(replace(inp, scan=replace(inp.scan, scans=scans)))
    one_2g = band_of(report, "AP-1", Band.GHZ_2)
    unusable = next(f for f in one_2g.findings if f.code == "scan_unusable")
    assert unusable.severity is Severity.WARNING and message in unusable.message and unusable.band is Band.GHZ_2
    assert reason in report.partial_reasons and report.partial_reasons.count(reason) == 1
    assert "scan_unusable" not in codes(band_of(report, "AP-1", Band.GHZ_5).findings)


def test_access_points_sharing_a_name_are_named_with_their_macs_and_left_out() -> None:
    payload = fixture("stat_device.json")
    three = next(d for d in payload["data"] if d.get("name") == "AP-3")
    twin = {**three, "mac": "02:00:00:00:00:77", "_id": "000000000000000000000077"}
    inp = golden_input()
    snap = fixture_snapshot(extra_devices=[twin])
    report = analyze_site(replace(inp, snapshot=replace(inp.snapshot, access_points=snap.access_points)))
    duplicate = next(f for f in report.site_findings if f.code == "ap_name_duplicate")
    assert duplicate.severity is Severity.ERROR and duplicate.subject == "AP-3"
    assert three["mac"] in duplicate.message and "02:00:00:00:00:77" in duplicate.message
    assert [ap.name for ap in report.aps] == ["AP-1", "AP-2", "AP-4"]
    assert PartialReason.AP_NAME_DUPLICATE in report.partial_reasons and "ap_not_found" not in codes(
        report.site_findings
    )
    # The configured neighbor AP-3 is an unknown, blocking peer for AP-2 and AP-4, not a reading.
    at_two = next(row for row in band_of(report, "AP-2", Band.GHZ_5).neighbors if row.peer == "AP-3")
    assert at_two.rssi_dbm is None and at_two.reason is MissingReason.PEER_UNKNOWN
    assert report.scan.unknown_names == ()


def test_skipping_the_scan_leaves_the_controller_side_and_one_info() -> None:
    report = analyze_site(golden_input(skip_scan=True))
    assert codes(report.site_findings)[0] == "scan_skipped" and report.scan.state is ScanState.SKIPPED
    assert set(codes(report.site_findings)) == {"scan_skipped", "neighbors_asymmetric"}
    assert all(b.outcome is BandTxOutcome.SCAN_SKIPPED for ap in report.aps for b in ap.bands)
    assert report.recommendations == () and report.partial_reasons == ()
    assert report.compliance.evaluations and report.roaming


def test_the_mesh_guard_covers_child_and_parent_and_names_an_unresolved_parent() -> None:
    inp = golden_input()
    child = replace(
        ap_named(inp.snapshot, "AP-3"), uplink_type="wireless", uplink_mac=ap_named(inp.snapshot, "AP-2").mac
    )
    roles = mesh_roles(with_ap(inp.snapshot, child))
    assert roles.children == {"AP-3"} and roles.parents == {"AP-2"} and roles.unresolved_children == frozenset()
    by_bssid = replace(child, uplink_mac=ap_named(inp.snapshot, "AP-2").vaps[0].bssid)
    assert mesh_roles(with_ap(inp.snapshot, by_bssid)).parents == {"AP-2"}
    lost = replace(child, uplink_mac="02:00:00:00:00:99")
    report = analyze_site(replace(inp, snapshot=with_ap(inp.snapshot, lost)))
    three = next(ap for ap in report.aps if ap.name == "AP-3")
    assert "mesh_parent_unresolved" in codes(three.findings)
    guarded = analyze_site(replace(inp, snapshot=with_ap(inp.snapshot, child)))
    for ap in guarded.aps:
        if ap.name in ("AP-2", "AP-3"):
            for band in ap.bands:
                for rec in band.recommendations:
                    assert not (rec.setting == "tx_power" and rec.current is not None and rec.recommended < rec.current)


def test_asymmetric_neighbors_are_evaluated_both_ways_and_named() -> None:
    inp = golden_input()
    report = analyze_site(replace(inp, neighbors={"AP-1": frozenset({"AP-2"}), "AP-3": frozenset({"AP-2", "AP-4"})}))
    pairs = [(f.subject, f.peers) for f in report.site_findings if f.code == "neighbors_asymmetric"]
    assert pairs == [("AP-1", ("AP-2",)), ("AP-3", ("AP-2",)), ("AP-3", ("AP-4",))]
    assert [c.peer for c in band_of(report, "AP-2", Band.GHZ_2).neighbors] == ["AP-1", "AP-3"]
    # A pair with an unknown name is reported as `ap_not_found` only, not as asymmetric on top.
    ghost = analyze_site(replace(inp, neighbors={**inp.neighbors, "AP-4": frozenset({"Ghost"})}))
    asymmetric = [f for f in ghost.site_findings if f.code == "neighbors_asymmetric"]
    assert "ap_not_found" in codes(ghost.site_findings) and not any("Ghost" in f.peers for f in asymmetric)


def test_a_6_ghz_radio_is_detected_not_evaluated() -> None:
    inp = golden_input()
    payload = fixture("stat_device.json")
    six = next(d for d in payload["data"] if d["type"] == "uap")
    six["radio_table"].append({**six["radio_table"][1], "radio": "6e", "name": "rai1", "channel": 37, "ht": "80"})
    from unifiwifioptimizer.adapters.unifi import parse

    ap = parse.parse_devices({"data": [six]}).access_points[0]
    report = analyze_site(replace(inp, snapshot=with_ap(inp.snapshot, ap)))
    one = next(a for a in report.aps if a.name == "AP-1")
    assert "band_detected_not_evaluated" in codes(one.findings) and [b.band for b in one.bands] == [
        Band.GHZ_2,
        Band.GHZ_5,
    ]


def test_clients_are_reported_per_radio_only_when_requested() -> None:
    without = analyze_site(golden_input())
    assert all(b.clients is None for ap in without.aps for b in ap.bands)
    inp = golden_input(clients=True)
    with_clients = analyze_site(inp)
    assert any(b.clients is not None for ap in with_clients.aps for b in ap.bands)
    assert "clients_unassignable" not in codes(with_clients.site_findings)
    assert inp.snapshot.clients is not None
    stray = ClientSighting(
        ap_mac="02:00:00:00:00:99",
        band=Band.GHZ_5,
        essid=None,
        channel=60,
        signal_dbm=-50,
        noise_dbm=None,
        satisfaction_pct=None,
        fast_transition=None,
    )
    unplaced = analyze_site(replace(inp, snapshot=replace(inp.snapshot, clients=(*inp.snapshot.clients, stray))))
    finding = next(f for f in unplaced.site_findings if f.code == "clients_unassignable")
    assert finding.message == "client sightings not placed on a radio: 1 access point not in the snapshot"


def test_the_min_rssi_advisories_fire_on_a_structural_gap_and_on_a_late_wlan_trigger_each_for_its_own_cause(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "unifiwifioptimizer.analysis.site_analyzer.band_floor_wording", lambda band: f"FLOOR-{band.value}"
    )
    # Three gaps on 5 GHz: AP-1 is raised to its maximum with AP-2 still below the corridor (row 11, marker
    # `*`), AP-2 sits at its effective maximum (row 10), AP-3 is unsighted by AP-4 at the maximum (row 6). An
    # enabled Minimum RSSI on each of them gets the alternative advisory and not the ordering one.
    inp = replace(golden_input(), rf=RfSettings(client_tx_dbm=15))
    snap = inp.snapshot
    for name in ("AP-1", "AP-2", "AP-3"):
        snap = with_ap(snap, with_radio(ap_named(snap, name), Band.GHZ_5, min_rssi_enabled=True, min_rssi_dbm=-80))
    report = analyze_site(replace(inp, snapshot=snap))
    one_5g, two_5g, three_5g = (band_of(report, name, Band.GHZ_5) for name in ("AP-1", "AP-2", "AP-3"))
    assert (one_5g.outcome, two_5g.outcome, three_5g.outcome) == (
        BandTxOutcome.RAISE_TO_MAXIMUM,
        BandTxOutcome.COVERAGE_GAP,
        BandTxOutcome.NO_SIGHTING,
    )
    assert next(r for r in one_5g.neighbors if r.peer == "AP-2").marker is NeighborMarker.BELOW_UNFIXABLE
    for band in (one_5g, two_5g, three_5g):
        advisory = next(f for f in band.findings if f.code == "min_rssi_without_alternative")
        assert advisory.severity is Severity.ADVISORY
        assert "the weakest neighbor stays below FLOOR-5g even at the effective maximum" in advisory.message
        assert "min_rssi_before_roaming" not in codes(band.findings)
    # The late trigger: AP-1 (20 dBm, heard at -66) and AP-2 (23 dBm, heard at -80) alone broadcast the WLAN.
    # AP-2's floor-clamped uplink value -83 is below what the controller accepts, so the WLAN threshold is -80;
    # at AP-1 it fires at -75 on the downlink, below AP-1's Minimum RSSI target of -72.
    pair = with_groups(fixture_snapshot(), ("g1", ("AP-1", "AP-2")))
    pair = with_ap(pair, with_radio(ap_named(pair, "AP-1"), Band.GHZ_5, min_rssi_enabled=True, min_rssi_dbm=-80))
    pair = with_ap(pair, with_stats(ap_named(pair, "AP-2"), Band.GHZ_5, observed_tx_dbm=23))
    pair = replace(pair, wlans=(groups_wlan("SSID-1", "g1"),))
    scan = site_scan(
        pair,
        {
            "AP-1": [hears(pair, "AP-1", **{"AP-2": {Band.GHZ_2: -70, Band.GHZ_5: -80}})],
            "AP-2": [hears(pair, "AP-2", **{"AP-1": {Band.GHZ_2: -70, Band.GHZ_5: -66}})],
        },
    )
    neighbors = {"AP-1": frozenset({"AP-2"}), "AP-2": frozenset({"AP-1"})}
    late = analyze_site(replace(inp, snapshot=pair, scan=scan, neighbors=neighbors))
    (target,) = late.roaming
    assert (target.status, target.threshold_dbm, target.limiting) == (WlanRoamingStatus.OK, -80, ("AP-2",))
    assert target.derived_dbm == -83
    advisory = next(f for f in band_of(late, "AP-1", Band.GHZ_5).findings if f.code == "min_rssi_before_roaming")
    assert "(-75 dBm at the client)" in advisory.message and "(-72 dBm)" in advisory.message
    assert "min_rssi_without_alternative" not in codes(band_of(late, "AP-1", Band.GHZ_5).findings)
    # No hint while the threshold is below -70; a 30 dBm client raises it to -68.
    assert "roaming_threshold_above_guidance" not in codes(late.site_findings)
    high_rf = replace(inp, snapshot=pair, scan=scan, neighbors=neighbors, rf=RfSettings(client_tx_dbm=30))
    (hint,) = [f for f in analyze_site(high_rf).site_findings if f.code == "roaming_threshold_above_guidance"]
    assert (hint.subject, hint.severity) == ("SSID-1", Severity.INFO)
    assert "-68 dBm" in hint.message and "-70 dBm" in hint.message
    # The hint belongs to a mapped, enabled WLAN whose profile expects Handoff Suggestions.
    for quiet_input in (
        replace(high_rf, wlan_profiles={"SSID-1": "IoT"}),
        replace(high_rf, wlan_profiles={}),
        replace(high_rf, snapshot=replace(pair, wlans=(groups_wlan("SSID-1", "g1", enabled=False),))),
    ):
        assert "roaming_threshold_above_guidance" not in codes(analyze_site(quiet_input).site_findings)
    # Both heard inside the corridor: the WLAN threshold (-75, AP-2's uplink value) fires at -70 on AP-1's
    # downlink and at -67 on AP-2's, both above the -72 targets, and no neighbor is out of reach: no advisory.
    both = with_ap(pair, with_radio(ap_named(pair, "AP-2"), Band.GHZ_5, min_rssi_enabled=True, min_rssi_dbm=-80))
    scan = site_scan(
        both,
        {
            "AP-1": [hears(both, "AP-1", **{"AP-2": {Band.GHZ_2: -70, Band.GHZ_5: -66}})],
            "AP-2": [hears(both, "AP-2", **{"AP-1": {Band.GHZ_2: -70, Band.GHZ_5: -66}})],
        },
    )
    quiet = analyze_site(replace(inp, snapshot=both, scan=scan, neighbors=neighbors))
    (target,) = quiet.roaming
    assert (target.status, target.threshold_dbm) == (WlanRoamingStatus.OK, -75)
    for name in ("AP-1", "AP-2"):
        band = band_of(quiet, name, Band.GHZ_5)
        assert band.outcome is BandTxOutcome.IN_CORRIDOR
        assert band.recommendations[1].setting == "min_rssi" and band.recommendations[1].current == -80
        assert "min_rssi_before_roaming" not in codes(band.findings)
        assert "min_rssi_without_alternative" not in codes(band.findings)


def test_min_rssi_without_a_configured_neighbor_gets_the_advisory_and_an_unconfigured_ap_none() -> None:
    inp = replace(golden_input(), rf=RfSettings(client_tx_dbm=15))
    snap = inp.snapshot
    for name in ("AP-1", "AP-3"):
        for band in (Band.GHZ_2, Band.GHZ_5):
            snap = with_ap(snap, with_radio(ap_named(snap, name), band, min_rssi_enabled=True, min_rssi_dbm=-80))
    # AP-1 is configured with no neighbor at all; AP-3 is absent from the configuration.
    neighbors = {"AP-1": frozenset(), "AP-2": frozenset({"AP-4"}), "AP-4": frozenset({"AP-2"})}
    report = analyze_site(replace(inp, snapshot=snap, neighbors=neighbors))
    for band in (Band.GHZ_2, Band.GHZ_5):
        alone = band_of(report, "AP-1", band)
        finding = next(f for f in alone.findings if f.code == "min_rssi_without_alternative")
        assert "no neighbor is configured on this band" in finding.message
        assert "min_rssi_without_alternative" not in codes(band_of(report, "AP-3", band).findings)
    assert not next(ap for ap in report.aps if ap.name == "AP-3").configured


def test_prepare_site_tx_checks_counts_zero_sightings() -> None:
    # A radio below its maximum with a both-way miss is one pending TX change.
    inp = golden_input()
    snap = inp.snapshot
    lowered = ap_named(snap, "AP-3")
    lowered = replace(
        lowered,
        radios=tuple(replace(r, configured_tx_dbm=15) if r.band is Band.GHZ_5 else r for r in lowered.radios),
        radio_stats=tuple(replace(s, observed_tx_dbm=15) if s.band is Band.GHZ_5 else s for s in lowered.radio_stats),
    )
    report = analyze_site(replace(inp, snapshot=with_ap(snap, lowered)))
    three_5g = band_of(report, "AP-3", Band.GHZ_5)
    assert three_5g.outcome is BandTxOutcome.NO_SIGHTING and three_5g.recommendations[0].is_change
    assert report.pending_tx_changes == GOLDEN.pending_tx_changes + 1


def test_prepare_site_tx_checks_zero_when_all_ok() -> None:
    # Every band in its corridor counts nothing. Every TX recommendation of the golden
    # site turned into a confirmation leaves eight TX recommendations and a pending count of zero.
    def confirmed(rec):  # type: ignore[no-untyped-def]
        if rec.setting != TX_POWER or rec.current is None:
            return rec
        return replace(rec, kind=RecommendationKind.CONFIRMED, recommended=rec.current)

    all_ok = replace(
        GOLDEN,
        aps=tuple(
            replace(
                ap, bands=tuple(replace(b, recommendations=tuple(map(confirmed, b.recommendations))) for b in ap.bands)
            )
            for ap in GOLDEN.aps
        ),
    )
    assert sum(1 for r in all_ok.recommendations if r.setting == TX_POWER) == 8 and all_ok.pending_tx_changes == 0
    assert GOLDEN.pending_tx_changes == 4


def test_clients_are_counted_against_the_min_rssi_that_can_be_set() -> None:
    # A 30 dBm client pushes the derived uplink values above the controller's upper stop.
    report = analyze_site(replace(golden_input(clients=True), rf=RfSettings(client_tx_dbm=30)))
    moved = 0
    for ap in report.aps:
        for band in ap.bands:
            if band.clients is None:
                continue
            rec = next(r for r in band.recommendations if r.setting == "min_rssi")
            assert band.clients.min_rssi_dbm == rec.recommended
            assert MIN_RSSI_MIN_DBM <= rec.recommended <= MIN_RSSI_MAX_DBM
            if rec.derived_dbm is not None:
                moved += 1
                # The derived values are above the range here, so the upper stop is where they land.
                assert rec.derived_dbm > MIN_RSSI_MAX_DBM and rec.recommended == MIN_RSSI_MAX_DBM == -67
    assert moved


def test_a_client_between_the_set_value_and_the_derived_value_is_not_counted_below_min_rssi() -> None:
    inp = replace(golden_input(clients=True), rf=RfSettings(client_tx_dbm=30))
    assert inp.snapshot.clients is not None
    base = analyze_site(inp)
    target = next(
        (ap.name, band.band, rec)
        for ap in base.aps
        for band in ap.bands
        if band.clients is not None
        for rec in band.recommendations
        if rec.setting == "min_rssi" and rec.derived_dbm is not None and rec.derived_dbm > rec.recommended
    )
    name, band_of_target, rec = target
    assert rec.derived_dbm is not None
    stray = ClientSighting(
        ap_mac=ap_named(inp.snapshot, name).mac,
        band=band_of_target,
        essid=None,
        channel=60,
        signal_dbm=rec.derived_dbm - 1,
        noise_dbm=None,
        satisfaction_pct=None,
        fast_transition=None,
    )
    more = analyze_site(replace(inp, snapshot=replace(inp.snapshot, clients=(*inp.snapshot.clients, stray))))
    before, after = band_of(base, name, band_of_target).clients, band_of(more, name, band_of_target).clients
    assert before is not None and after is not None
    # Below the derived value, but not below the -67 that is actually set.
    assert (after.total, after.below_min_rssi) == (before.total + 1, before.below_min_rssi)
    # One dB under the upper stop is below the value that is set: the cutoff sits at -67, not at the lower stop.
    assert rec.recommended == MIN_RSSI_MAX_DBM
    below_set = replace(stray, signal_dbm=MIN_RSSI_MAX_DBM - 1)
    both = replace(inp.snapshot, clients=(*inp.snapshot.clients, stray, below_set))
    final = band_of(analyze_site(replace(inp, snapshot=both)), name, band_of_target).clients
    assert final is not None
    assert (final.total, final.below_min_rssi) == (before.total + 2, before.below_min_rssi + 1)


def test_a_missing_5_ghz_channel_list_is_a_site_finding_and_not_an_access_point_one() -> None:
    inp = golden_input()
    ai = inp.snapshot.settings.channel_ai
    assert ai is not None
    snapshot = replace(inp.snapshot, settings=replace(inp.snapshot.settings, channel_ai=replace(ai, channels={})))
    report = analyze_site(replace(inp, snapshot=snapshot))
    unknown = [f for f in report.site_findings if f.code == "channel_candidates_unknown"]
    assert [(f.subject, f.band) for f in unknown] == [(snapshot.site.id, Band.GHZ_5)]
    assert all(f.code != "channel_candidates_unknown" for ap in report.aps for b in ap.bands for f in b.findings)


# --- the empty-band message names the measured quick-scan cause only where it was measured ---------------------


def _empty_band_text(model: str | None, firmware: str | None, band: Band) -> str:
    snap = fixture_snapshot()
    ap = replace(ap_named(snap, "AP-1"), model=model, firmware=firmware)
    scan = site_scan(
        snap,
        {
            "AP-1": [
                scan_pass(
                    band_scan(Band.GHZ_2, (), BandScanStatus.EMPTY), band_scan(Band.GHZ_5, (), BandScanStatus.EMPTY)
                )
            ]
        },
    )
    (finding,) = _band_scan_findings(ap, band, scan, True, [], [])
    assert finding.code == "radio_restart_suggested"
    return finding.message


GENERIC_EMPTY = (
    "the scan saw nothing on this band, so its readings of its neighbors and its channel evidence are missing; "
    "restart the radio or the access point to restore it"
)


@pytest.mark.parametrize("firmware", ["6.7.31.15618", "6.7.57.15670", "6.7.57", "6.7.58.15850"])
def test_a_u6_lite_on_the_measured_firmware_names_the_quick_scan_on_5_ghz(firmware: str) -> None:
    text = _empty_band_text("UAL6", firmware, Band.GHZ_5)
    assert (
        text.startswith("the scan saw nothing on this band; ")
        and "quick scan" in text
        and "03:00 controller time" in text
    )
    assert "restarting the access point restored it in the measured cases" in text


@pytest.mark.parametrize(
    ("model", "firmware", "band"),
    [
        ("UAL6", "6.7.57.15670", Band.GHZ_2),
        ("UAL6", "6.7.59.1", Band.GHZ_5),
        ("UAL6", "6.7.30.1", Band.GHZ_5),
        ("UAL6", "6.7.570.1", Band.GHZ_5),
        ("UAL6", None, Band.GHZ_5),
        (None, "6.7.57.15670", Band.GHZ_5),
        ("UAPA693", "8.8.14.20179", Band.GHZ_5),
        ("UAPA693", "6.7.57.1", Band.GHZ_5),
    ],
)
def test_every_other_empty_band_keeps_the_generic_text(model: str | None, firmware: str | None, band: Band) -> None:
    assert _empty_band_text(model, firmware, band) == GENERIC_EMPTY


def test_a_radios_power_verdict_rests_on_its_neighbors_readings_not_on_its_own_band_scan() -> None:
    # AP-4's 2.4 GHz scan is `empty` in the golden site. AP-3 measured AP-4 there, so AP-4's verdict is the same with
    # a working own scan; only AP-3's reading of AP-4 changes, from a reciprocity estimate to a measurement.
    empty = golden_input()
    assert isinstance(empty.scan, SiteScan)
    working_pass = scan_pass(
        band_scan(Band.GHZ_2, (reading(empty.snapshot, "AP-3", Band.GHZ_2, -77),)),
        band_scan(Band.GHZ_5),
    )
    scans = tuple(
        replace(s, passes=tuple(replace(p, bands=working_pass.bands) for p in s.passes if isinstance(p, ScanPass)))
        if s.ap_name == "AP-4"
        else s
        for s in empty.scan.scans
    )
    working = replace(empty, scan=replace(empty.scan, scans=scans))

    def verdict(inp: SiteAnalysisInput) -> Recommendation:
        recs: list[Recommendation] = [
            r for r in band_of(analyze_site(inp), "AP-4", Band.GHZ_2).recommendations if r.setting == TX_POWER
        ]
        (rec,) = recs
        return rec

    assert verdict(empty) == verdict(working) and verdict(empty).kind is RecommendationKind.CHANGE

    def of_ap_4(inp: SiteAnalysisInput) -> NeighborRow:
        rows: list[NeighborRow] = [
            r for r in band_of(analyze_site(inp), "AP-3", Band.GHZ_2).neighbors if r.peer == "AP-4"
        ]
        (row,) = rows
        return row

    assert (of_ap_4(empty).source, of_ap_4(empty).reason) == (ReadingSource.RECIPROCITY, MissingReason.PEER_SCAN_EMPTY)
    assert of_ap_4(working).source is ReadingSource.MEASURED


def test_the_interface_down_finding_names_the_toggle_the_scan_ran_with() -> None:
    inp = golden_input()
    site = inp.scan
    assert isinstance(site, SiteScan)
    down = tuple(scan_pass(two=band_scan(Band.GHZ_2, (), BandScanStatus.INTERFACE_DOWN)) for _ in range(3))

    def message(toggle: bool) -> str:
        scans = tuple(
            replace(s, passes=down, interface_toggle=toggle) if s.ap_name == "AP-1" else s for s in site.scans
        )
        report = analyze_site(replace(inp, scan=replace(site, scans=scans)))
        messages: list[str] = [
            f.message for f in band_of(report, "AP-1", Band.GHZ_2).findings if f.code == "scan_unusable"
        ]
        return messages[0]

    lost = ", so its readings of its neighbors and its channel evidence are missing"
    assert message(False) == (
        "the scan interface is down and `scan_interface_toggle` is off; enable it to let the scan bring it up" + lost
    )
    assert message(True) == (
        "the scan interface is down and could not be brought up (not a managed interface, or ifconfig up failed)" + lost
    )


def test_a_minimum_rssi_enabled_without_a_value_says_the_controller_sent_none() -> None:
    inp = golden_input()
    enabled = with_radio(ap_named(inp.snapshot, "AP-2"), Band.GHZ_2, min_rssi_enabled=True, min_rssi_dbm=None)
    report = analyze_site(replace(inp, snapshot=with_ap(inp.snapshot, enabled)))
    (rec,) = [r for r in band_of(report, "AP-2", Band.GHZ_2).recommendations if r.setting == "min_rssi"]
    assert rec.kind is RecommendationKind.CHANGE and rec.current is None
    assert rec.reason == "enabled, but the controller sent no value"


# --- an observed power the radio cannot have run at is not a number anywhere in the analysis -------------------


def _handoff_pair(observed_ap2: int | None = None, *, one_way: bool = False) -> SiteAnalysisInput:
    """AP-1 and AP-2 alone broadcast the WLAN, Minimum RSSI is enabled on both, and each hears the other at -66 on
    5 GHz (`one_way`: AP-2's 5 GHz scan failed, so AP-1's cell of AP-2 is a reciprocity substitute)."""
    base = replace(golden_input(), rf=RfSettings(client_tx_dbm=15))
    pair = with_groups(fixture_snapshot(), ("g1", ("AP-1", "AP-2")))
    for name in ("AP-1", "AP-2"):
        pair = with_ap(pair, with_radio(ap_named(pair, name), Band.GHZ_5, min_rssi_enabled=True, min_rssi_dbm=-80))
    if observed_ap2 is not None:
        pair = with_ap(pair, with_stats(ap_named(pair, "AP-2"), Band.GHZ_5, observed_tx_dbm=observed_ap2))
    pair = replace(pair, wlans=(groups_wlan("SSID-1", "g1"),))
    ap2_scan = (
        scan_pass(five=band_scan(Band.GHZ_5, (), BandScanStatus.FAILED))
        if one_way
        else hears(pair, "AP-2", **{"AP-1": {Band.GHZ_2: -70, Band.GHZ_5: -66}})
    )
    scan = site_scan(
        pair,
        {"AP-1": [hears(pair, "AP-1", **{"AP-2": {Band.GHZ_2: -70, Band.GHZ_5: -66}})], "AP-2": [ap2_scan]},
    )
    neighbors = {"AP-1": frozenset({"AP-2"}), "AP-2": frozenset({"AP-1"})}
    return replace(base, snapshot=pair, scan=scan, neighbors=neighbors)


def _settings(report: SiteReport, ap: str) -> list[str]:
    return [r.setting for r in band_of(report, ap, Band.GHZ_5).recommendations]


@pytest.mark.parametrize("observed", [0, 1, 29])
def test_a_power_below_the_minimum_or_above_the_maximum_gets_no_minimum_rssi_and_no_handoff_contribution(
    observed: int,
) -> None:
    # AP-2's 5 GHz range is 6 to 24 dBm: 0 and 1 are below it, 29 above.
    control = analyze_site(_handoff_pair())
    (ok,) = control.roaming
    assert (ok.status, ok.threshold_dbm) == (WlanRoamingStatus.OK, -72)
    assert _settings(control, "AP-2") == [TX_POWER, "min_rssi"]
    assert "receiver_diff" not in codes(band_of(control, "AP-1", Band.GHZ_5).findings)

    report = analyze_site(_handoff_pair(observed))
    assert band_of(report, "AP-2", Band.GHZ_5).outcome is BandTxOutcome.NOT_EVALUABLE
    assert _settings(report, "AP-2") == []
    assert "min_rssi_before_roaming" not in codes(band_of(report, "AP-2", Band.GHZ_5).findings)
    (target,) = report.roaming
    assert (target.status, target.threshold_dbm) == (WlanRoamingStatus.INCOMPLETE, None)
    assert target.reasons == ("AP-2: the 5 GHz power the controller reports is not usable",)
    roaming_check = next(c for e in report.compliance.evaluations for c in e.checks if c.code == "roaming_assistant")
    assert roaming_check.status.value == "incomplete"
    # The peer keeps its own recommendations and loses the offset it computed from the unusable power.
    assert _settings(report, "AP-1") == [TX_POWER, "min_rssi"]
    (neighbor,) = band_of(report, "AP-1", Band.GHZ_5).neighbors
    assert neighbor.rssi_dbm == -66 and neighbor.receiver_diff_db is None
    assert "receiver_diff" not in codes(band_of(report, "AP-1", Band.GHZ_5).findings)


def test_a_power_that_is_not_usable_turns_the_peers_reciprocity_cell_into_a_blocking_one() -> None:
    control = analyze_site(_handoff_pair(one_way=True))
    peer = band_of(control, "AP-1", Band.GHZ_5)
    assert peer.outcome is BandTxOutcome.IN_CORRIDOR
    assert [n.source for n in peer.neighbors] == [ReadingSource.RECIPROCITY]
    hostile = analyze_site(_handoff_pair(29, one_way=True))
    stale = band_of(hostile, "AP-1", Band.GHZ_5)
    assert stale.outcome is BandTxOutcome.NO_EVALUABLE_NEIGHBOR and TX_POWER not in _settings(hostile, "AP-1")
    (neighbor,) = stale.neighbors
    assert neighbor.rssi_dbm is None and neighbor.source is None


def test_a_power_that_is_not_usable_removes_the_clients_counted_on_that_radio() -> None:
    inp = golden_input(clients=True)
    assert band_of(analyze_site(inp), "AP-2", Band.GHZ_5).clients is not None
    odd = replace(
        inp, snapshot=with_ap(inp.snapshot, with_stats(ap_named(inp.snapshot, "AP-2"), Band.GHZ_5, observed_tx_dbm=29))
    )
    band = band_of(analyze_site(odd), "AP-2", Band.GHZ_5)
    assert band.outcome is BandTxOutcome.NOT_EVALUABLE and band.clients is None
    assert "min_rssi" not in [r.setting for r in band.recommendations]
