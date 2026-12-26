"""Transmit power per radio: one outcome from an ordered decision table (docs/ALGORITHM.md §4).

The weakest evaluable neighbor reading is an upper bound of the true weakest, so an increase is safe
while a neighbor is unevaluated, but a reduction, a confirmation or a "too strong" claim is not; a peer
missed in both directions with working scans is a verdict of its own (docs/ALGORITHM.md §4, Zero
sightings). The effective maximum is demonstrated by the radio, reported by the serving PHY's limits, or the
model maximum (docs/ALGORITHM.md §4); the configured power counts only in Custom mode — outside it the
configured value is stale.
"""

from collections.abc import Sequence
from dataclasses import dataclass

from unifiwifioptimizer.analysis.listing import listed
from unifiwifioptimizer.analysis.neighbors import PeerReading
from unifiwifioptimizer.domain.analysis import BandTxOutcome, MaxReason, MaxSource, NeighborMarker
from unifiwifioptimizer.domain.models import DFS_WAIT_STATE, AccessPoint, Band, TxPowerMode
from unifiwifioptimizer.domain.ranges import bounds
from unifiwifioptimizer.domain.report import TX_POWER, Finding, Recommendation, RecommendationKind, Severity
from unifiwifioptimizer.domain.scan import PhyChannelPower
from unifiwifioptimizer.rf.channel_power import reported_ceiling
from unifiwifioptimizer.rf.channels import cac_seconds
from unifiwifioptimizer.rf.constants import HYSTERESIS_DOWN_DB
from unifiwifioptimizer.rf.corridor import Corridor
from unifiwifioptimizer.rf.txpower import EffectiveMax, effective_max_tx, recommend_tx


@dataclass(frozen=True, slots=True, kw_only=True)
class TxSummary:
    effective_dbm: int | None
    configured_dbm: int | None
    mode: TxPowerMode | None
    min_dbm: int | None
    max_dbm: int | None
    effective_max_dbm: int | None
    effective_max_source: MaxSource | None
    effective_max_reason: MaxReason | None

    @property
    def effective_max_verified(self) -> bool:
        return self.effective_max_source is MaxSource.DEMONSTRATED


@dataclass(frozen=True, slots=True, kw_only=True)
class BandTxResult:
    outcome: BandTxOutcome
    summary: TxSummary
    recommendation: Recommendation | None
    findings: tuple[Finding, ...]
    # Marker per peer name for the neighbor table; peers without a marker are absent.
    markers: dict[str, NeighborMarker]
    weakest_dbm: int | None
    # A neighbor stays out of reach even at the effective maximum: the structural rows (6 at the maximum,
    # 10) and every `BELOW_UNFIXABLE` marker. Read by the Min-RSSI ordering advisory.
    coverage_gap: bool


def effective_maximum(ap: AccessPoint, band: Band, table: PhyChannelPower | MaxReason) -> EffectiveMax | None:
    """None until the controller sent the observed power and the model range."""
    radio, stats = ap.radio(band), ap.stats(band)
    if radio is None or stats is None or radio.max_tx_dbm is None or stats.observed_tx_dbm is None:
        return None
    observed = ap.usable_tx_dbm(band)
    ceiling = (
        table
        if isinstance(table, MaxReason)
        else reported_ceiling(
            band,
            stats.channel,
            stats.width_mhz,
            stats.extension_channel,
            table.limits,
            radio.max_tx_dbm,
            radio.antenna_gain_dbi,
        )
    )
    return effective_max_tx(radio.tx_power_mode, radio.configured_tx_dbm, observed, radio.max_tx_dbm, ceiling)


def summarize(ap: AccessPoint, band: Band, cap: EffectiveMax | None) -> TxSummary:
    radio, stats = ap.radio(band), ap.stats(band)
    return TxSummary(
        effective_dbm=stats.observed_tx_dbm if stats is not None else None,
        configured_dbm=radio.configured_tx_dbm if radio is not None else None,
        mode=radio.tx_power_mode if radio is not None else None,
        min_dbm=radio.min_tx_dbm if radio is not None else None,
        max_dbm=radio.max_tx_dbm if radio is not None else None,
        effective_max_dbm=cap.dbm if cap is not None else None,
        effective_max_source=cap.source if cap is not None else None,
        effective_max_reason=cap.reason if cap is not None else None,
    )


def _at_maximum(cap: EffectiveMax) -> str:
    if cap.source is MaxSource.REPORTED:
        if cap.limit_dbm is not None and cap.dbm > cap.limit_dbm:
            return f"{cap.dbm} dBm, within rounding of the access point's reported limit {cap.limit_dbm} dBm"
        return f"{cap.dbm} dBm, the access point's reported limit"
    return f"the effective maximum {cap.dbm} dBm"


def _headroom_unverified(cap: EffectiveMax, current: int) -> str:
    not_shown = f"the radio has not demonstrated power above {current} dBm on this channel"
    if cap.source is MaxSource.REPORTED:
        return f"the access point's limits allow {cap.dbm} dBm; {not_shown}; apply the change and re-run to confirm"
    why = f" ({cap.reason.words})" if cap.reason is not None else ""
    return f"no power limit stands behind the model maximum {cap.dbm} dBm{why}; {not_shown}"


def _finding(
    severity: Severity, code: str, ap: AccessPoint, band: Band, message: str, peers: Sequence[str] = ()
) -> Finding:
    return Finding(severity=severity, code=code, message=message, subject=ap.name, band=band, peers=tuple(peers))


def _recommendation(
    ap: AccessPoint, band: Band, summary: TxSummary, current: int, recommended: int, kind: RecommendationKind,
    reason: str, unverified: bool = False,
) -> Recommendation:  # fmt: skip
    return Recommendation(
        code=TX_POWER,
        subject=ap.name,
        band=band,
        setting=TX_POWER,
        current=current,
        recommended=recommended,
        kind=kind,
        reason=reason,
        current_mode=summary.mode,
        unverified_headroom=unverified,
    )


def _names(cells: Sequence[PeerReading]) -> list[str]:
    return [c.peer for c in cells]


def _reason_text(cells: Sequence[PeerReading]) -> str:
    return listed([f"{c.peer}: {c.why.words}" for c in cells])


def _coverage_gap_text(at_maximum: str, names: Sequence[str]) -> str:
    return (
        f"at {at_maximum} and unsighted by {listed(names)} both ways: no reading supports a hand-off; "
        "verify with clients, then reposition or add an access point"
    )


def _no_sighting_reason(ap_name: str, names: Sequence[str]) -> str:
    return f"no sighting in either direction between {ap_name} and {listed(names)}"


def _too_strong_text(min_tx: int, above: Sequence[str], ap_name: str, excess: int) -> str:
    return (
        f"even at the minimum {min_tx} dBm, {listed(above)} would still hear {ap_name} {excess} dB above "
        "the corridor: reposition, disable the band on a middle access point, or accept the overlap"
    )


def _not_sent_text(missing: Sequence[str]) -> str:
    return f"the controller did not send {', '.join(missing)}"


def _unusable_text(ap: AccessPoint, band: Band, current: int, min_tx: int, max_tx: int) -> str:
    if min_tx <= current <= max_tx:
        return f"the controller reports {current} dBm, which is no transmit power"
    radio = ap.radio(band)
    gain = radio.antenna_gain_dbi if radio is not None else None
    # A value above the maximum may be an EIRP; below the minimum nothing makes it one.
    eirp = (
        f"; as an EIRP it would fit {max_tx} dBm plus {gain} dBi"
        if gain and max_tx < current <= max_tx + gain + 1
        else ""
    )
    return f"the controller reports {current} dBm, outside the setting range {bounds(min_tx, max_tx)} dBm{eirp}"


def _no_neighbor_evaluable_text(cells: Sequence[PeerReading]) -> str:
    return f"no configured neighbor could be evaluated ({_reason_text(cells)})"


def _reduction_blocked_text(cells: Sequence[PeerReading]) -> str:
    return f"a reduction waits until every configured neighbor is evaluated ({_reason_text(cells)})"


def _not_evaluated_text(cells: Sequence[PeerReading]) -> str:
    return f"{len(cells)} configured neighbor(s) could not be evaluated ({_reason_text(cells)})"


def _peers_not_evaluated(ap: AccessPoint, band: Band, blocking: Sequence[PeerReading]) -> Finding:
    return _finding(
        Severity.WARNING,
        "peers_not_evaluated",
        ap,
        band,
        _not_evaluated_text(blocking),
        _names(blocking),
    )


def band_floor_wording(band: Band) -> str:
    return "the cell edge" if band is Band.GHZ_5 else "the 2.4 GHz corridor floor (edge minus the overlap allowance)"


def analyze_band_tx(
    ap: AccessPoint,
    band: Band,
    cells: Sequence[PeerReading],
    corridor: Corridor,
    scan_skipped: bool,
    table: PhyChannelPower | MaxReason,
) -> BandTxResult:
    """Rows 1-13 of the decision table, first match wins; `cells` are the subject's configured peers on the
    band, `table` the serving PHY's limits or the reason there are none."""
    cap = effective_maximum(ap, band, table)
    summary = summarize(ap, band, cap)
    markers: dict[str, NeighborMarker] = {}
    weakest = min((c.rssi_dbm for c in cells if c.rssi_dbm is not None), default=None)

    def result(
        outcome: BandTxOutcome,
        recommendation: Recommendation | None = None,
        findings: Sequence[Finding] = (),
        structural: bool = False,
    ) -> BandTxResult:
        return BandTxResult(
            outcome=outcome,
            summary=summary,
            recommendation=recommendation,
            findings=tuple(findings),
            markers=markers,
            weakest_dbm=weakest,
            coverage_gap=structural or NeighborMarker.BELOW_UNFIXABLE in markers.values(),
        )

    # Rows 1-3: nothing to judge on this radio.
    if scan_skipped:
        return result(BandTxOutcome.SCAN_SKIPPED)
    if ap.offline:
        return result(BandTxOutcome.OFFLINE)
    stats = ap.stats(band)
    if stats is not None and stats.state == DFS_WAIT_STATE:
        try:
            seconds = cac_seconds(stats.channel, stats.width_mhz)
        except ValueError:
            seconds = None
        wait = f"up to {seconds} s" if seconds is not None else "the channel availability check"
        return result(
            BandTxOutcome.DFS_WAIT,
            findings=[
                _finding(
                    Severity.INFO,
                    "dfs_cac",
                    ap,
                    band,
                    f"radio in DFS channel availability check on channel {stats.channel}; re-run after {wait}",
                )
            ],
        )
    # Row 4: the numbers the table needs, consistent with each other.
    current, min_tx, max_tx = summary.effective_dbm, summary.min_dbm, summary.max_dbm
    if current is None or min_tx is None or max_tx is None or cap is None:
        missing = [
            name
            for name, value in (("tx_power", current), ("min_txpower", min_tx), ("max_txpower", max_tx))
            if value is None
        ]
        return result(
            BandTxOutcome.NOT_EVALUABLE,
            findings=[_finding(Severity.WARNING, "tx_not_evaluable", ap, band, _not_sent_text(missing))],
        )
    if ap.usable_tx_dbm(band) is None:
        return result(
            BandTxOutcome.NOT_EVALUABLE,
            findings=[
                _finding(
                    Severity.WARNING, "tx_not_evaluable", ap, band, _unusable_text(ap, band, current, min_tx, max_tx)
                )
            ],
        )
    eff_max = cap.dbm
    at_max = current >= eff_max
    # Row 5.
    if not cells:
        return result(BandTxOutcome.NO_PEERS)
    blocking = [c for c in cells if c.blocking]
    both_way = [c for c in cells if c.both_way_miss]
    extra: list[Finding] = [_peers_not_evaluated(ap, band, blocking)] if blocking else []
    # Row 6: a miss in both directions with working scans.
    if both_way:
        names = _names(both_way)
        if at_max:
            warning = _finding(
                Severity.WARNING,
                "coverage_gap",
                ap,
                band,
                _coverage_gap_text(_at_maximum(cap), names),
                names,
            )
            held = _recommendation(
                ap,
                band,
                summary,
                current,
                current,
                RecommendationKind.HELD,
                "at the effective maximum, neighbor unsighted",
            )
            return result(BandTxOutcome.NO_SIGHTING, held, [warning, *extra], structural=True)
        change = _recommendation(
            ap, band, summary, current, eff_max, RecommendationKind.CHANGE,
            _no_sighting_reason(ap.name, names), unverified=not cap.verified,
        )  # fmt: skip
        return result(BandTxOutcome.NO_SIGHTING, change, extra)
    # Row 7: nothing to compare against.
    if weakest is None:
        warning = _finding(
            Severity.WARNING,
            "peers_not_evaluated",
            ap,
            band,
            _no_neighbor_evaluable_text(cells),
            _names(cells),
        )
        return result(BandTxOutcome.NO_EVALUABLE_NEIGHBOR, None, [warning])
    plan = recommend_tx(current, min_tx, eff_max, weakest, corridor)
    _mark(markers, cells, corridor, plan.recommended - current, min_tx - current)
    # Rows 8/9.
    if corridor.contains(weakest):
        if blocking:
            held = _recommendation(
                ap, band, summary, current, current, RecommendationKind.HELD, "no change; not fully evaluated"
            )
            return result(BandTxOutcome.IN_CORRIDOR_PARTIAL, held, extra)
        confirmed = _recommendation(
            ap, band, summary, current, current, RecommendationKind.CONFIRMED, "weakest neighbor inside the corridor"
        )
        return result(BandTxOutcome.IN_CORRIDOR, confirmed)
    # Rows 10/11: the corridor is out of reach upwards.
    if plan.uncapped > eff_max:
        short = corridor.low - (weakest + (eff_max - current))
        if at_max:
            below = sorted((c.rssi_dbm, c.peer) for c in cells if c.rssi_dbm is not None and c.rssi_dbm < corridor.low)
            warning = _finding(
                Severity.WARNING,
                "coverage_gap",
                ap,
                band,
                f"the weakest reading ({below[0][1]}) is {short} dB below {band_floor_wording(band)} at "
                f"{_at_maximum(cap)}; modeled: verify with clients, then add an access point or accept the gap",
                [peer for _, peer in below],
            )
            held = _recommendation(
                ap, band, summary, current, current, RecommendationKind.HELD, "at the effective maximum"
            )
            return result(BandTxOutcome.COVERAGE_GAP, held, [warning, *extra], structural=True)
        findings = list(extra)
        if not cap.verified:
            findings.append(
                _finding(
                    Severity.INFO,
                    "headroom_unverified",
                    ap,
                    band,
                    _headroom_unverified(cap, current),
                )
            )
        change = _recommendation(
            ap,
            band,
            summary,
            current,
            eff_max,
            RecommendationKind.CHANGE,
            "weakest neighbor below the corridor",
            unverified=not cap.verified,
        )
        return result(BandTxOutcome.RAISE_TO_MAXIMUM, change, findings)
    reduces = plan.recommended < current
    # Row 12: still above the corridor at the minimum.
    if plan.uncapped < min_tx and weakest + (min_tx - current) > corridor.high:
        if blocking:
            if reduces:
                held = _recommendation(
                    ap,
                    band,
                    summary,
                    current,
                    current,
                    RecommendationKind.HELD,
                    "reduction blocked: neighbors not evaluated",
                )
                blocked = _finding(
                    Severity.WARNING,
                    "reduction_blocked",
                    ap,
                    band,
                    _reduction_blocked_text(blocking),
                    _names(blocking),
                )
                return result(BandTxOutcome.REDUCTION_BLOCKED, held, [blocked])
            held = _recommendation(
                ap, band, summary, current, current, RecommendationKind.HELD, _hold_reason(current, min_tx)
            )
            return result(BandTxOutcome.OUT_OF_CORRIDOR, held, extra)
        above = [c.peer for c in cells if c.rssi_dbm is not None and c.rssi_dbm + (min_tx - current) > corridor.high]
        excess = weakest + (min_tx - current) - corridor.high
        warning = _finding(
            Severity.WARNING,
            "too_strong_at_minimum",
            ap,
            band,
            _too_strong_text(min_tx, above, ap.name, excess),
            above,
        )
        kind = RecommendationKind.CHANGE if reduces else RecommendationKind.HELD
        reason = "weakest neighbor above the corridor" if reduces else _hold_reason(current, min_tx)
        rec = _recommendation(ap, band, summary, current, plan.recommended, kind, reason)
        return result(BandTxOutcome.TOO_STRONG_AT_MINIMUM, rec, [warning])
    # Row 13.
    if reduces and blocking:
        held = _recommendation(
            ap, band, summary, current, current, RecommendationKind.HELD, "reduction blocked: neighbors not evaluated"
        )
        blocked = _finding(
            Severity.WARNING,
            "reduction_blocked",
            ap,
            band,
            _reduction_blocked_text(blocking),
            _names(blocking),
        )
        return result(BandTxOutcome.REDUCTION_BLOCKED, held, [blocked])
    if plan.recommended == current:
        held = _recommendation(
            ap, band, summary, current, current, RecommendationKind.HELD, _hold_reason(current, min_tx)
        )
        return result(BandTxOutcome.OUT_OF_CORRIDOR, held, extra)
    direction = "below" if plan.recommended > current else "above"
    change = _recommendation(
        ap, band, summary, current, plan.recommended, RecommendationKind.CHANGE,
        f"weakest neighbor {direction} the corridor", unverified=plan.recommended > current and not cap.verified,
    )  # fmt: skip
    return result(BandTxOutcome.OUT_OF_CORRIDOR, change, extra)


def _hold_reason(current: int, min_tx: int) -> str:
    """Only a reduction clamped at the radio minimum can fall under the hysteresis step (ALGORITHM §4)."""
    if current == min_tx:
        return "already at the radio minimum"
    return (
        f"held by hysteresis (the {current - min_tx} dB reduction to the minimum {min_tx} dBm is below the "
        f"{HYSTERESIS_DOWN_DB} dB step)"
    )


def _mark(
    markers: dict[str, NeighborMarker], cells: Sequence[PeerReading], corridor: Corridor, shift: int, to_minimum: int
) -> None:
    """`shift` is the recommended change, `to_minimum` the change down to the radio minimum (≤ 0)."""
    for cell in cells:
        if cell.rssi_dbm is None:
            continue
        if cell.rssi_dbm < corridor.low:
            markers[cell.peer] = (
                NeighborMarker.BELOW_UNFIXABLE if cell.rssi_dbm + shift < corridor.low else NeighborMarker.BELOW_FIXED
            )
        elif cell.rssi_dbm + to_minimum > corridor.high:
            markers[cell.peer] = NeighborMarker.ABOVE_UNFIXABLE


def apply_mesh_guard(ap: AccessPoint, band: Band, result: BandTxResult) -> BandTxResult:
    """Post-table override: a radio carrying a wireless uplink (child or parent) never gets a reduction."""
    rec = result.recommendation
    if rec is None or rec.current is None or rec.recommended >= rec.current:
        return result
    held = Recommendation(
        code=rec.code, subject=rec.subject, band=rec.band, setting=rec.setting, current=rec.current,
        recommended=rec.current, kind=RecommendationKind.HELD, reason="wireless uplink guard",
        current_mode=rec.current_mode,
    )  # fmt: skip
    info = _finding(
        Severity.INFO,
        "mesh_uplink_guard",
        ap,
        band,
        "this radio carries a wireless uplink; no reduction is recommended",
    )
    return BandTxResult(
        outcome=result.outcome,
        summary=result.summary,
        recommendation=held,
        findings=(*result.findings, info),
        markers=result.markers,
        weakest_dbm=result.weakest_dbm,
        coverage_gap=result.coverage_gap,
    )
