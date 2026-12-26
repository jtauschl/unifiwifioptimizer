"""Plain-text renderers: the read-only subcommands and the analysis report. No color codes — the report is
read in terminals and pasted into tickets alike; `--json` exists for machines."""

import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from typing import NamedTuple

from unifiwifioptimizer.app.use_cases import SiteOverview, SitesOverview
from unifiwifioptimizer.compliance.rules import RULE_BY_CODE
from unifiwifioptimizer.domain.analysis import (
    BandTxOutcome,
    ChannelPlanMethod,
    MaxSource,
    MissDirection,
    MissingReason,
    NeighborMarker,
    ReadingSource,
    RoamingCap,
    WlanRoamingStatus,
)
from unifiwifioptimizer.domain.commands import PROGRAM
from unifiwifioptimizer.domain.models import Band, DeviceState, FieldProblem, TxPowerMode, usable_power
from unifiwifioptimizer.domain.ranges import bounds
from unifiwifioptimizer.domain.report import (
    BEACON_EVIDENCE_GAP,
    MIN_RSSI,
    TX_POWER,
    ApReport,
    BandChannelPlan,
    BandReport,
    ChannelAssignment,
    ChannelPlanStatus,
    CheckResult,
    CheckStatus,
    Deferral,
    Finding,
    MinRssiState,
    NeighborRow,
    Recommendation,
    RecommendationKind,
    ScanState,
    Severity,
    SiteReport,
    TxSummaryReport,
    WlanEvaluation,
    WlanRoamingSummary,
)
from unifiwifioptimizer.domain.run_status import SiteStatus
from unifiwifioptimizer.domain.scan import (
    FAILURE_ADVICE,
    ScanFailureKind,
    TrustStepContext,
    failure_step,
    failure_words,
)
from unifiwifioptimizer.report.exit_note import exit_note
from unifiwifioptimizer.report.safe_text import (
    REPORT_MARKS,
    cell_width,
    fit_cells,
    hides_nothing,
    safe_line_start,
    safe_text,
)
from unifiwifioptimizer.report.ui_paths import in_ui_order, ui_hint, ui_path
from unifiwifioptimizer.rf.constants import (
    MIN_RSSI_MAX_DBM,
    MIN_RSSI_MIN_DBM,
    MIN_RSSI_VENDOR_START_DBM,
    ROAMING_ASSISTANT_MAX_DBM,
    ROAMING_ASSISTANT_MIN_DBM,
)


def _column(value: str, cells: int) -> str:
    """`value` as a table cell of exactly `cells` terminal cells: sanitized, cut with an ellipsis when it is wider, and
    padded; a bound in code points alone lets wide text take twice the room."""
    text = safe_text(value)
    if cell_width(text) > cells:
        text = fit_cells(text, cells - 1) + "…"
    return text + " " * (cells - cell_width(text))


def render_sites(overview: SitesOverview) -> str:
    lines = ["", f"  {'Site ID':<{SITE_ID_COLUMN}}  {'Site Name':<{SITE_NAME_COLUMN}}  Access Points"]
    for summary in overview.sites:
        count = str(summary.access_point_count)
        if summary.unparsable_count:
            count += f" (+{summary.unparsable_count} unparsable)"
        site_id = _column(summary.site.id, SITE_ID_COLUMN)
        description = _column(summary.site.description, SITE_NAME_COLUMN)
        lines.append(f"  {site_id}  {description}  {count}")
    if not overview.sites:
        lines.append("  No UniFi sites were returned by the controller.")
    lines.append("")
    return "\n".join(lines) + "\n" + render_problems(overview.problems)


def render_site(overview: SiteOverview) -> str:
    lines: list[str] = [
        "",
        Row(f"{SITE_ID_PREFIX}{safe_text(overview.site.id)}", SITE_VALUE_COLUMN),
        Row(f"{SITE_NAME_PREFIX}{safe_text(overview.site.description)}", SITE_VALUE_COLUMN),
        "",
    ]
    lines.append("  WLANs:")
    wlans = sorted(overview.wlans, key=lambda w: w.name)
    lines += [f"    {safe_text(w.name)} ({'enabled' if w.enabled else 'disabled'})" for w in wlans] or ["    none"]
    lines += ["", "  Access Points:"]
    aps = sorted(overview.access_points, key=lambda ap: ap.name)
    for ap in aps:
        radios = ", ".join(
            f"{r.band.label} ch {r.channel if r.channel is not None else 'auto'}/{r.width_mhz} MHz" for r in ap.radios
        )
        model = safe_text(ap.model) if ap.model is not None else "unknown model"
        lines.append(f"    {safe_text(ap.name)} ({model}, {ap.mac}) {radios}")
    for device in overview.unparsable_devices:
        label = safe_text(device.name) if device.name is not None else (device.mac or "unknown device")
        lines.append(f"    {label}: not usable ({safe_text(device.reason, SENTENCE_MAX)})")
    if not aps and not overview.unparsable_devices:
        lines.append("    none")
    lines.append("")
    return "\n".join(_fold(line, WIDTH) for line in lines) + "\n" + render_problems(overview.problems)


def render_problems(problems: tuple[FieldProblem, ...]) -> str:
    if not problems:
        return ""
    lines = [f"  Note: {len(problems)} controller field(s) could not be used:"]
    lines += [f"    {safe_text(p.path, SENTENCE_MAX)}: {safe_text(p.message, SENTENCE_MAX)}" for p in problems[:20]]
    if len(problems) > 20:
        lines.append(f"    ... and {len(problems) - 20} more")
    return "\n".join(_fold(line, WIDTH) for line in lines) + "\n\n"


# --- the analysis report ---------------------------------------------------------------------------------------

STATUS_MARK: Mapping[CheckStatus, str] = {
    CheckStatus.PASSED: "✓",
    CheckStatus.FAILED: "✗",
    CheckStatus.INCOMPLETE: "?",
    CheckStatus.NOT_EVALUABLE: "?",
    CheckStatus.NOT_APPLICABLE: "-",
    CheckStatus.NOT_PRESCRIBED: "·",
}
SEVERITY_MARK: Mapping[Severity, str] = {
    Severity.INFO: "·",
    Severity.ADVISORY: "!",
    Severity.WARNING: "*",
    Severity.ERROR: "✗",
}
KIND_MARK: Mapping[RecommendationKind, str] = {
    RecommendationKind.CHANGE: "✗",
    RecommendationKind.CONFIRMED: "✓",
    RecommendationKind.HELD: "-",
    RecommendationKind.CONDITIONAL: "·",
}
MARKER_GLYPH: Mapping[NeighborMarker, str] = {
    NeighborMarker.BELOW_FIXED: "°",
    NeighborMarker.BELOW_UNFIXABLE: "*",
    NeighborMarker.ABOVE_UNFIXABLE: "*",
}
SOURCE_MARK: Mapping[ReadingSource, str] = {ReadingSource.RECIPROCITY: "~"}
INFO_MARK = SEVERITY_MARK[Severity.INFO]
ADVISORY_MARK = SEVERITY_MARK[Severity.ADVISORY]
ERROR_MARK = SEVERITY_MARK[Severity.ERROR]
CHANGE_MARK = KIND_MARK[RecommendationKind.CHANGE]
CONFIRMED_MARK = KIND_MARK[RecommendationKind.CONFIRMED]
# What each mark says, in the order the legend prints them. A mark of a mapping above that is missing here, or listed
# here and printed by no mapping, fails `tests/unit/report/test_legend.py`.
MARK_MEANING: Mapping[str, str] = {
    "✓": "ok",
    "✗": "failed or change",
    "?": "not judged",
    "-": "not applicable or held",
    "·": "information, conditional or not prescribed",
    "!": "check",
    "*": "warning",
}
NEIGHBOR_MARK_MEANING: Mapping[str, str] = {
    "°": "below the corridor now, lifted to its lower edge or above",
    "*": "outside it even after the change",
    "~": "predicted from the opposite direction",
}
GLOSSARY: Mapping[str, str] = {
    "AP": "access point",
    "EIRP": "effective isotropic radiated power",
    "DFS": "dynamic frequency selection",
    "CAC": "channel availability check",
    "SNR": "signal-to-noise ratio",
}
RSSI_COLUMN = 16
READINGS_COLUMN = 8
DIFF_COLUMN = 13
# What a band row without a transmit-power recommendation lacks, by the decision-table row that applied. `OFFLINE` has
# no entry: an offline access point reports no bands.
MISSING_PRECONDITION: Mapping[BandTxOutcome, str] = {
    BandTxOutcome.SCAN_SKIPPED: "no scan ran",
    BandTxOutcome.DFS_WAIT: "radio in its DFS channel availability check",
    BandTxOutcome.NOT_EVALUABLE: "the controller's power values are missing or not usable",
    BandTxOutcome.NO_EVALUABLE_NEIGHBOR: "no configured neighbor could be evaluated",
    BandTxOutcome.NO_PEERS: "no configured neighbor on this band",
}
NO_RECOMMENDATION = "no recommendation"
RULE = "━" * 64
# Wide enough for the longest check label plus its colon, so every value column starts at the same place.
LABEL = 34
# The WLAN check rows carry the controller UI's own labels, the longest of which is wider.
WLAN_ROW_LABEL = 36
NAME = 24
SITE_ID_COLUMN = 20
SITE_NAME_COLUMN = 24
SITE_ID_PREFIX = "  Site ID:   "
SITE_NAME_PREFIX = "  Site Name: "
# Where the value of the `site` header rows starts; both prefixes are this wide.
SITE_VALUE_COLUMN = len(SITE_NAME_PREFIX)
# What a tool sentence may hold before the sanitizer stops it: a sentence composed from parser-bounded names and
# `listed` names stays below it, so only text a hostile controller shaped reaches it.
SENTENCE_MAX = 1024
NOT_SENT_VALUE = "not sent by the controller"
# The report is read in terminals and pasted into tickets; a line wider than this many terminal cells is folded with a
# hanging indent so that a value column or a bullet stays recognizable as the start of its line.
WIDTH = 80
SETTING_LABEL: Mapping[str, str] = {TX_POWER: "Transmit Power", MIN_RSSI: "Minimum RSSI"}
CHECK_LABELS: Mapping[str, str] = {
    "wlan_enabled": "WLAN Enabled",
    "roaming_assistant": "Handoff Suggestions (802.11v)",
    "roaming_assistant_6g": "Handoff Suggestions (802.11v) 6 GHz",
    "speed_limit": "WiFi Speed Limit",
}
SCOPE_NOTE = (
    "Scope note: this tool works from UniFi controller configuration and AP-to-AP neighbor scans. It cannot "
    "see non-WiFi RF interference (BLE/Zigbee/microwave — needs a spectrum analyzer), per-client MCS or retry "
    "statistics, real client roaming timing, or packet captures. Neighbor RSSI is an AP-to-AP beacon reading; "
    "client thresholds are converted to the uplink the controller evaluates with {client_power}, "
    "so a client with a weaker radio is still worse off than the corridor suggests. "
    "Recommendations are static-analysis heuristics, not runtime KPIs."
)


class Sentence(str):
    """A line of running text. `_fold` continues it under its own first column; any other line is an item and
    continues past its opener."""

    __slots__ = ()


class Row(str):
    """An item line whose value starts at `column`, in terminal cells: `_fold` continues it under that column. The
    producer states the column; a string operation (`rstrip`, `+`, an f-string) returns a plain `str`, so a `Row`
    has to reach `_fold` as built."""

    __slots__ = ("column",)
    column: int

    def __new__(cls, text: str, column: int) -> "Row":
        row = super().__new__(cls, text)
        row.column = column
        return row


class _Note(NamedTuple):
    """One line of the `Notes` block, with the severity that ranks it for the top note of the result block."""

    severity: Severity
    text: str


def name(value: str) -> str:
    """An access point or WLAN name wherever the report prints one; names open lines, so they may not start
    with one of the report's own marks."""
    return safe_line_start(value, NAME)


def check_label(code: str) -> str:
    rule = RULE_BY_CODE.get(code)
    if rule is not None:
        return rule.label
    return CHECK_LABELS.get(code, code.replace("_", " "))


HEADER_LABEL = 10


def _labeled(label: str, text: str) -> Row:
    prefix = f"  {label:<{HEADER_LABEL}} "
    return Row(prefix + text, cell_width(prefix))


def _header(title: str, value: str, *more: tuple[str, str]) -> list[str]:
    return [RULE, *(_labeled(row, text) for row, text in ((title, value), *more)), RULE, ""]


def _site_header(report: SiteReport) -> list[str]:
    return _header(
        "Site",
        f"{name(report.site_id)}  ({name(report.site_name)})",
        ("Report", f"{report.captured_at.isoformat(timespec='minutes')}, {PROGRAM} {report.tool_version}"),
    )


def _setting(label: str, text: str) -> Row:
    prefix = f"  {label:<{LABEL}} "
    return Row(prefix + text, cell_width(prefix))


def _environment(report: SiteReport) -> list[str]:
    env, rf = report.environment, report.rf
    preset = env.preset if env.preset is not None else "custom"
    lines = [
        RULE,
        "  Environment",
        RULE,
        "",
        _setting("Path-loss model:", f"{preset} (n = {env.exponent:g}, 2.4 GHz extra loss {env.delta_db:.2f} dB)"),
        _setting(
            "Cell edge:", f"{rf.cell_edge_dbm} dBm (noise floor {rf.noise_floor_dbm} dBm + SNR {rf.required_snr_db} dB)"
        ),
    ]
    for band in sorted(report.corridors, key=lambda b: b.value):
        corridor = report.corridors[band]
        lines.append(
            _setting(f"Target RSSI @ neighbor {band.label}:", f"{bounds(corridor.low_dbm, corridor.high_dbm)} dBm")
        )
    client = f"(client {rf.client_tx_dbm} dBm)"
    if rf.client_tx_dbm_5g_upper is not None:
        client = "(assumed client TX by channel)"
    lines.append(_setting("Minimum RSSI:", f"corridor floor - {rf.min_rssi_offset_db} dB, on the uplink {client}"))
    if rf.client_tx_dbm_5g_upper is not None:
        lines.append(
            _setting(
                "Assumed client TX:",
                f"base {rf.client_tx_dbm} dBm; 5 GHz blocks within ch 100-140 {rf.client_tx_dbm_5g_upper} dBm",
            )
        )
    lines += [
        Sentence(
            f"  {'':<{LABEL}} Ubiquiti recommends it for high-density sites; "
            f"{MIN_RSSI_VENDOR_START_DBM} dBm as a home/office starting point"
        ),
        _setting(
            "Roaming trigger bounds:",
            f"{bounds(rf.roam_floor_dbm, rf.roam_ceiling_dbm)} dBm (margin {rf.roam_margin_db} dB)",
        ),
        _setting("Scan passes:", _scan_passes(report)),
        "",
    ]
    return lines


_WAITS_FOR = {
    Deferral.CHANNEL_PLAN: "provisional: re-run after the channel changes are applied",
    Deferral.TX_CHANGE: "provisional: re-run after the transmit-power changes are applied",
}


_UNJUDGED_WORDS: Mapping[CheckStatus, str] = {
    CheckStatus.NOT_PRESCRIBED: "not set by profile",
    CheckStatus.NOT_APPLICABLE: "not applicable",
}


def _check_line(check: CheckResult, *, hints_only: bool = False, more_reasons: int = 0) -> list[str]:
    mark = STATUS_MARK[check.status]
    value = check.actual if check.status is CheckStatus.PASSED else check.expected
    if check.status is CheckStatus.FAILED and check.actual is not None:
        value = f"{check.expected} (currently {check.actual})"
    if check.status in (CheckStatus.NOT_APPLICABLE, CheckStatus.NOT_PRESCRIBED) and check.actual is not None:
        value = f"{check.actual} ({_UNJUDGED_WORDS[check.status]}: {check.detail})"
    elif check.status in (CheckStatus.INCOMPLETE, CheckStatus.NOT_EVALUABLE, CheckStatus.NOT_APPLICABLE):
        value = check.detail or check.status.value
    elif check.status is CheckStatus.NOT_PRESCRIBED:
        value = f"{NOT_SENT_VALUE} ({_UNJUDGED_WORDS[check.status]}: {check.detail})"
    more = f" (+{more_reasons} more: --details)" if more_reasons else ""
    prefix = f"    {mark} {check_label(check.code):<{WLAN_ROW_LABEL}} "
    lines: list[str] = [Row(f"{prefix}{safe_text(value or '', SENTENCE_MAX)}{more}", cell_width(prefix))]
    if check.status is CheckStatus.FAILED and check.detail:
        lines.append(f"        {safe_text(check.detail, SENTENCE_MAX)}")
    if check.deferred_by is not None:
        lines.append(f"        {_WAITS_FOR[check.deferred_by]}")
        return lines
    path = ui_hint(check.code) if hints_only else ui_path(check.code)
    if check.status is CheckStatus.FAILED and path is not None:
        lines.append(f"        → {path}")
    return lines


def _finding_line(finding: Finding, indent: str = "    ", with_subject: bool = False) -> str:
    subject = f"{name(finding.subject)}: " if with_subject else ""
    peers = f" [{', '.join(name(p) for p in finding.peers)}]" if finding.peers else ""
    return f"{indent}{SEVERITY_MARK[finding.severity]} {subject}{safe_text(finding.message, SENTENCE_MAX)}{peers}"


def _wlan_title(evaluation: WlanEvaluation) -> str:
    title = f"{name(evaluation.wlan)}  (profile {name(evaluation.profile)})"
    if evaluation.network is None:
        return title
    vlan = "untagged" if evaluation.vlan is None else f"VLAN {evaluation.vlan}"
    return f"{title}  → network {name(evaluation.network)}, {vlan}"


def _wlans(report: SiteReport) -> list[str]:
    lines: list[str] = []
    roaming = {r.wlan: r for r in report.roaming}
    for finding in report.compliance.findings:
        lines.append(_finding_line(finding, "  ", with_subject=True))
    if report.compliance.findings:
        lines.append("")
    for evaluation in report.compliance.evaluations:
        lines += _header("WLAN", _wlan_title(evaluation))
        for check in in_ui_order(evaluation.checks, lambda item: item.code):
            lines += _check_line(check)
            if check.code == "roaming_assistant":
                summary = roaming.get(evaluation.wlan)
                lines += _roaming_detail(summary, report, shown=_reasons_in_check(check, summary))
        for finding in evaluation.findings:
            lines.append(_finding_line(finding))
        lines.append("")
    return lines


def _reasons_in_check(check: CheckResult, summary: WlanRoamingSummary | None) -> int:
    """How many of the target's reasons the check line itself already states: the first, when the check is
    incomplete for that target."""
    if summary is None or summary.status is not WlanRoamingStatus.INCOMPLETE or not summary.reasons:
        return 0
    return 1 if check.status is CheckStatus.INCOMPLETE and check.detail.endswith(summary.reasons[0]) else 0


def _roaming_detail(summary: WlanRoamingSummary | None, report: SiteReport, shown: int) -> list[str]:
    if summary is None:
        return []
    lines: list[str] = []
    for detail in summary.per_ap:
        if detail.assumed_client_tx_dbm is not None:
            lines.append(
                f"        {name(detail.ap)}: derived {detail.uplink_dbm} dBm on the uplink "
                f"(assumed client TX {detail.assumed_client_tx_dbm} dBm)"
            )
        if detail.cap is RoamingCap.NONE:
            continue
        where = f"weakest neighbor {name(detail.weakest_peer)} at {detail.weakest_rssi_dbm} dBm"
        # Plain detail lines under the check, like the incomplete reasons and the notes: a bullet glyph
        # here would read as a severity.
        if detail.cap is RoamingCap.FLOOR:
            lines.append(
                f"        {name(detail.ap)}: {where} would give {detail.raw_cap_dbm} dBm at the client, below the "
                f"floor {report.rf.roam_floor_dbm} dBm; clamped to the floor ({detail.uplink_dbm} dBm on the "
                "uplink) — by this model no neighbor is in reach; verify with clients before moving an access point"
            )
        else:
            lines.append(
                f"        {name(detail.ap)}: lowered to {detail.uplink_dbm} dBm on the uplink; {where} is below "
                "the corridor"
            )
    if summary.limiting and summary.status is WlanRoamingStatus.OK:
        lines.append(f"        limiting access point(s): {', '.join(name(a) for a in summary.limiting)}")
    if summary.derived_dbm is not None:
        lines.append(
            f"        derived {summary.derived_dbm} dBm is outside the range the controller accepts "
            f"({bounds(ROAMING_ASSISTANT_MIN_DBM, ROAMING_ASSISTANT_MAX_DBM)} dBm); the target stops at "
            f"{summary.threshold_dbm} dBm"
        )
    if summary.status is WlanRoamingStatus.INCOMPLETE:
        lines += [f"        {safe_line_start(reason, SENTENCE_MAX)}" for reason in summary.reasons[shown:]]
    if summary.tx_change_pending:
        lines.append(
            f"        Note: {report.pending_5g_tx_changes_of(summary.broadcasting)} pending 5 GHz transmit-power "
            "change(s) on the access points of this WLAN; apply those first and re-run; the threshold follows the "
            "effective power"
        )
    return lines


HEADROOM_CAVEAT = (
    "Headroom above the demonstrated power is unverified: the access point may hold it at the channel's regulatory "
    "limit; re-run to see the power it runs."
)
UNVERIFIED_ROW_NOTE = "headroom unverified, see the note below the table"


def _target_eirp_dbm(rec: Recommendation, antenna_gain_dbi: int | None) -> int | None:
    """The EIRP the target implies, the same sum the row shows for the current setting."""
    return rec.recommended + antenna_gain_dbi if antenna_gain_dbi is not None else None


def _tx_evidence(rec: Recommendation) -> str:
    """What the Transmit Power table does not carry: how the target follows from the current value. Only a change has
    one; a held or confirmed row is complete in the table."""
    if rec.current is None:
        return "set the target of the Transmit Power table"
    delta = rec.recommended - rec.current
    return f"{'raise' if delta > 0 else 'reduce'} by {abs(delta)} dB from {rec.current} dBm"


def _channel_text(band: BandReport) -> str:
    """The channel the radio reports; when it reports none, say so (a configured Auto is a setting, not a channel)."""
    return str(band.channel) if band.channel is not None else "unavailable"


def _min_rssi_state_text(state: MinRssiState) -> str:
    if not state.enabled:
        return "disabled"
    return f"enabled at {state.dbm} dBm" if state.dbm is not None else "enabled, value not sent"


def _min_rssi_missing(band: BandReport) -> str:
    """Why a band has no Minimum RSSI recommendation, in the order the analysis checks its preconditions."""
    if band.outcome in (BandTxOutcome.SCAN_SKIPPED, BandTxOutcome.DFS_WAIT):
        return MISSING_PRECONDITION[band.outcome]
    if not band.neighbors:
        return MISSING_PRECONDITION[BandTxOutcome.NO_PEERS]
    if band.tx.effective_dbm is None:
        return "the controller reports no effective power"
    if _usable_dbm(band.tx) is None:
        return "the controller's power is not usable (see the Transmit Power table)"
    return NO_RECOMMENDATION


def _min_rssi_value(rec: Recommendation, state: MinRssiState) -> str:
    if rec.kind is RecommendationKind.CONDITIONAL:
        text = f"disabled (if enabled: {rec.recommended} dBm on the uplink)"
    elif rec.kind is RecommendationKind.CHANGE:
        now = f"currently {state.dbm} dBm" if state.dbm is not None else "the controller sent no value"
        text = f"enabled, set {rec.recommended} dBm ({now})"
    else:
        text = f"enabled, {state.dbm} dBm"
    if rec.derived_dbm is not None:
        text += (
            f"; derived {rec.derived_dbm} dBm is outside the range the controller accepts "
            f"({bounds(MIN_RSSI_MIN_DBM, MIN_RSSI_MAX_DBM)} dBm)"
        )
    return text


def _usable_dbm(tx: TxSummaryReport) -> int | None:
    """The sent power when it is above 0 dBm and inside the sent setting range.

    The analysis applies the same rule and also drops a radio in its DFS check.
    """
    return usable_power(tx.effective_dbm, tx.min_dbm, tx.max_dbm)


def _regulatory_cap(tx: TxSummaryReport) -> bool:
    """A Custom radio running below its configured power is held down by a cap; one above it has a stale value."""
    usable = _usable_dbm(tx)
    return (
        tx.mode is TxPowerMode.CUSTOM
        and tx.configured_dbm is not None
        and usable is not None
        and usable < tx.configured_dbm
    )


def _max_basis(tx: TxSummaryReport) -> str:
    if tx.effective_max_source is MaxSource.REPORTED:
        return " (reported by the access point)"
    if tx.effective_max_source is MaxSource.MODEL:
        reason = f"; {tx.effective_max_reason.words}" if tx.effective_max_reason is not None else ""
        return f" (model maximum{reason})"
    return ""


def _band(band: BandReport) -> list[str]:
    tx = band.tx
    channel = _channel_text(band)
    if band.channel is not None:
        channel += " (auto)" if band.channel_auto else ""
        if band.configured_channel is not None and band.configured_channel != band.channel:
            channel += f", configured {band.configured_channel}"
    if band.dfs:
        channel += f", DFS (CAC {band.cac_seconds} s)" if band.cac_seconds is not None else ", DFS"
    power = "n/a" if tx.effective_dbm is None else f"{tx.effective_dbm} dBm"
    if tx.mode is not None and tx.mode is not TxPowerMode.CUSTOM:
        power += f" ({tx.mode.value}"
        power += f", configured {tx.configured_dbm} dBm is stale)" if tx.configured_dbm is not None else ")"
    elif tx.configured_dbm is not None and tx.configured_dbm != tx.effective_dbm:
        power += f" (configured {tx.configured_dbm} dBm"
        power += ", regulatory cap)" if _regulatory_cap(tx) else ")"
    if tx.effective_max_dbm is not None:
        power += f"; max {tx.effective_max_dbm} dBm{_max_basis(tx)}"
    width = f"{band.width_mhz} MHz" if band.width_mhz is not None else "n/a"
    lines = [f"  {band.band.label}  (channel {channel}, width {width}, TX {power})", ""]
    if band.outcome in (BandTxOutcome.OFFLINE, BandTxOutcome.SCAN_SKIPPED):
        return lines
    if band.neighbors:
        lines.append(
            f"  {'Neighbor AP:':<{NAME}}  {'RSSI @ neighbor':<{RSSI_COLUMN}}"
            f"{'readings':>{READINGS_COLUMN}}  {'receiver diff':>{DIFF_COLUMN}}"
        )
        for row in band.neighbors:
            peer = name(row.peer)
            if cell_width(peer) > NAME:
                lines.append(f"  {peer}")
                peer = ""
            prefix = f"  {_padded(peer, NAME, right=False)}  "
            if row.rssi_dbm is None:
                lines.append(Row(f"{prefix}— ({_missing_reason(row).words})", cell_width(prefix)))
                continue
            marker = MARKER_GLYPH[row.marker] if row.marker is not None else ""
            source = f" {SOURCE_MARK[row.source]}" if row.source is not None and row.source in SOURCE_MARK else ""
            diff = f"{row.receiver_diff_db:+d} dB" if row.receiver_diff_db else ""
            reading = f"{row.rssi_dbm} dBm{source}"
            lines.append(
                f"{prefix}{reading:<{RSSI_COLUMN}}{row.samples:>{READINGS_COLUMN}}"
                f"  {diff:>{DIFF_COLUMN}} {marker}".rstrip()
            )
        lines.append("")
    for finding in band.findings:
        lines.append(_finding_line(finding, "  "))
    if band.findings:
        lines.append("")
    recommendations = [
        rec for rec in band.recommendations if rec.setting != TX_POWER or rec.kind is RecommendationKind.CHANGE
    ]
    if recommendations:
        lines.append("  Recommendations:")
        for rec in recommendations:
            label = SETTING_LABEL.get(rec.setting, rec.setting)
            value = _tx_evidence(rec) if rec.setting == TX_POWER else _min_rssi_value(rec, band.min_rssi)
            if rec.setting == MIN_RSSI and band.assumed_client_tx_dbm is not None:
                value += f"; assumed client TX {band.assumed_client_tx_dbm} dBm"
            lines.append(_item(KIND_MARK[rec.kind], label, value, NAME))
            if rec.deferred_by is not None:
                # The transmit-power table already says what its rows wait for.
                if rec.setting != TX_POWER:
                    lines.append(f"        {_WAITS_FOR[rec.deferred_by]}")
                continue
            path = ui_path(rec.setting)
            if rec.is_change and path is not None:
                lines.append(f"        → {path}")
        lines.append("")
    extras: list[str] = []
    if band.airtime is not None:
        a = band.airtime
        parts = [
            f"utilization {a.utilization_pct} %" if a.utilization_pct is not None else None,
            f"self rx/tx {a.self_rx_pct}/{a.self_tx_pct} %"
            if a.self_rx_pct is not None or a.self_tx_pct is not None
            else None,
            f"retries {a.tx_retries_pct:g} %" if a.tx_retries_pct is not None else None,
            f"satisfaction {a.satisfaction_pct} %" if a.satisfaction_pct is not None else None,
            f"{a.client_count} client(s)" if a.client_count is not None else None,
        ]
        extras.append(f"  {INFO_MARK} airtime: " + ", ".join(p for p in parts if p is not None))
    if band.clients is not None:
        c = band.clients
        extras.append(
            f"  {INFO_MARK} clients: {c.total} associated, {c.below_min_rssi} below the recommended Minimum RSSI "
            f"{c.min_rssi_dbm} dBm "
            f"(weakest {c.weakest_dbm} dBm)"
        )
    if band.foreign is not None:
        f = band.foreign
        strongest = f" (strongest {f.strongest_dbm} dBm)" if f.strongest_dbm is not None else ""
        extras.append(
            f"  {INFO_MARK} foreign networks heard: {f.count}{strongest}, "
            f"{f.overlapping_count} on an overlapping channel"
        )
    if extras:
        lines += [*extras, ""]
    return lines


def _missing_reason(row: NeighborRow) -> MissingReason:
    if row.reason is None:
        raise ValueError(f"{row.peer}: a neighbor row without a reading carries no reason")
    return row.reason


def _ap(ap: ApReport) -> list[str]:
    model = f" ({safe_text(ap.model)})" if ap.model is not None else ""
    lines = _header("AP", f"{name(ap.name)}{model}")
    lines.insert(2, _labeled("MAC", ap.mac))
    if ap.state is DeviceState.DISCONNECTED:
        lines.append("  offline (no radio statistics)")
    for finding in ap.findings:
        lines.append(_finding_line(finding, "  "))
    if ap.findings:
        lines.append("")
    for band in ap.bands:
        lines += _band(band)
    return lines


def _band_row(label: str, text: str) -> Row:
    prefix = f"      {label:<{NAME}} "
    return Row(prefix + text, cell_width(prefix))


def _setup_band(band: BandReport, plan: BandChannelPlan, assignment: ChannelAssignment | None) -> list[str]:
    channel = _channel_text(band)
    width = f"{band.width_mhz} MHz" if band.width_mhz is not None else "width unknown"
    observed = f"ch {channel}/{width}"
    if band.channel_auto and band.channel is not None:
        observed += " (auto)"
    if band.configured_channel is not None and band.configured_channel != band.channel:
        observed += f", configured ch {band.configured_channel}"
    if plan.status is ChannelPlanStatus.UNAVAILABLE:
        channel_value = f"{observed}; plan unavailable"
    elif plan.status is ChannelPlanStatus.NO_IMPROVEMENT:
        channel_value = f"{observed}; no channel change proposed"
    else:
        if assignment is None:
            channel_value = f"{observed}; not in site-wide plan"
        elif assignment.current != assignment.proposed:
            target = f"ch {assignment.proposed}/{assignment.width_mhz} MHz"
            channel_value = f"{observed} → {'set fixed ' if band.channel_auto else ''}{target} (site-wide candidate)"
        elif band.channel_auto:
            channel_value = f"{observed}; set fixed ch {assignment.proposed} to keep the site-wide plan"
        else:
            channel_value = f"{observed}; keep in site-wide plan"
    lines: list[str] = [f"    {band.band.label}", _band_row("Channel", channel_value)]
    min_rec = {rec.setting: rec for rec in band.recommendations}.get(MIN_RSSI)
    current_min = _min_rssi_state_text(band.min_rssi)
    if min_rec is None:
        min_value = f"{current_min}; {_min_rssi_missing(band)}"
    elif min_rec.deferred_by is Deferral.CHANNEL_PLAN:
        min_value = f"{current_min}; reassess after channel changes"
    elif min_rec.deferred_by is Deferral.TX_CHANGE:
        min_value = f"{current_min}; reassess after the TX change"
    else:
        min_value = _min_rssi_value(min_rec, band.min_rssi)
        if band.assumed_client_tx_dbm is not None:
            min_value += f"; assumed client TX {band.assumed_client_tx_dbm} dBm"
    lines.append(_band_row("Minimum RSSI", min_value))
    return lines


def _ap_setup(report: SiteReport) -> list[str]:
    plan = report.extended_channel_plan
    if plan is None:
        return []
    by_band = {item.band: item for item in plan.bands}
    by_ap_band = {(item.band, assignment.ap): assignment for item in plan.bands for assignment in item.assignments}
    changed_bands = {item.band for item in plan.bands if item.has_changes}
    pending_tx = any(
        rec.setting == TX_POWER and rec.is_actionable
        for ap in report.aps
        for band in ap.bands
        for rec in band.recommendations
    )
    lines = [RULE, "  AP setup — current snapshot", RULE, ""]
    if changed_bands:
        labels = ", ".join(item.band.label for item in plan.bands if item.band in changed_bands)
        advice = "TX or Minimum RSSI"
        if Band.GHZ_5 in changed_bands:
            advice = "TX, Minimum RSSI or WLAN Handoff Suggestions (802.11v)"
        lines.append(
            Sentence(
                f"  Apply the complete site-wide candidate channel assignment for {labels}, then re-run before "
                f"using {advice} advice on those bands."
            )
        )
    if pending_tx:
        lines.append(Sentence("  After a TX change, re-run before setting Minimum RSSI from the new effective power."))
    if changed_bands or pending_tx:
        lines.append("")
    for item in plan.bands:
        if item.status is ChannelPlanStatus.UNAVAILABLE:
            lines.append(f"  {item.band.label} channel plan unavailable: {safe_text(item.reason or '', SENTENCE_MAX)}")
        elif item.status is ChannelPlanStatus.NO_IMPROVEMENT:
            lines.append(f"  {item.band.label}: no measured own-AP channel improvement")
    if any(item.status is not ChannelPlanStatus.RECOMMENDED for item in plan.bands):
        lines.append("")
    for ap in report.aps:
        model = f" ({safe_text(ap.model)})" if ap.model is not None else ""
        lines.append(f"  AP {name(ap.name)}{model}  MAC {ap.mac}")
        if ap.state is DeviceState.DISCONNECTED:
            lines.append("    offline — no radio statistics")
        for band in ap.bands:
            band_plan = by_band.get(band.band)
            if band_plan is not None:
                lines += _setup_band(band, band_plan, by_ap_band.get((band.band, ap.name)))
        if not ap.bands:
            lines.append("    no evaluated radios")
        for finding in ap.findings:
            if finding.code == "band_detected_not_evaluated" and finding.band is not None:
                lines.append(f"    {finding.band.label} detected, not evaluated")
        lines.append("")
    for device in report.unparsable:
        label = name(device.name) if device.name is not None else (device.mac or "unknown device")
        lines.append(f"  {label}: setup unavailable ({safe_text(device.reason, SENTENCE_MAX)})")
    if report.unparsable:
        lines.append("")
    return lines


def _groups(report: SiteReport) -> list[str]:
    reported = [g for g in report.groups if not g.clean]
    if not reported:
        return []
    lines = [RULE, "  Adjacency groups", RULE, ""]
    for group in reported:
        lines.append(f"  {', '.join(name(m) for m in group.members)}")
        for pair in group.missing:
            direction = {
                MissDirection.BOTH: f"{name(pair.a)} and {name(pair.b)}: no reading in either direction",
                MissDirection.A_TO_B: f"{name(pair.a)} is not heard by {name(pair.b)}",
                MissDirection.B_TO_A: f"{name(pair.b)} is not heard by {name(pair.a)}",
            }[pair.direction]
            reasons = f" ({'; '.join(safe_text(r, SENTENCE_MAX) for r in pair.reasons)})" if pair.reasons else ""
            lines.append(f"  {ADVISORY_MARK} {pair.band.label}: {direction}{reasons}")
        for band, a, b in group.overlapping:
            lines.append(f"  {ADVISORY_MARK} {band.label}: {name(a)} and {name(b)} overlap in channel")
        for band in group.reuse_infeasible:
            lines.append(f"  {ADVISORY_MARK} {band.label}: channel reuse infeasible for this group")
        lines.append("")
    return lines


def _failure_steps(report: SiteReport, steps: TrustStepContext) -> list[str]:
    """What to do about each kind of failed scan, once per kind for the site, in declaration order."""
    present = {kind for kinds in report.scan.failures_by_ap.values() for kind in kinds}
    return [
        f"{FAILURE_ADVICE[kind].words}: {failure_step(kind, report.site_id, steps)}"
        for kind in ScanFailureKind
        if kind in present
    ]


def _scan(report: SiteReport, steps: TrustStepContext) -> list[str]:
    scan = report.scan
    lines: list[str] = []
    for ap_name, kinds in scan.failures_by_ap.items():
        if kinds:
            ok = scan.successes_by_ap.get(ap_name, 0)
            lines.append(
                f"  {ADVISORY_MARK} {name(ap_name)}: {len(kinds)} failed pass(es), {ok} successful "
                f"({failure_words(kinds)})"
            )
    lines += [f"  {INFO_MARK} {step}" for step in _failure_steps(report, steps)]
    for unknown in scan.unknown_names:
        lines.append(f"  {ERROR_MARK} {name(unknown)}: configured under neighbors but not on the controller")
    if lines:
        lines = [RULE, "  Scan", RULE, "", *lines, ""]
    return lines


def _search_note(method: ChannelPlanMethod | None, budget: int) -> str:
    """The proof status of a plan: a search that ended on its budget has not proven the optimum."""
    if method is ChannelPlanMethod.HEURISTIC:
        return f"heuristic search, optimality not proven (budget {budget})"
    return f"{method} search"


def _channel_plan(report: SiteReport) -> list[str]:
    plan = report.extended_channel_plan
    if plan is None:
        return []
    lines = [RULE, "  Extended channel plan", RULE, ""]
    lines += [
        f"  Search budget: {plan.search_budget} candidates per group of coupled radios (rf.plan_search_budget)",
        "",
    ]
    for band in plan.bands:
        if band.status is ChannelPlanStatus.UNAVAILABLE:
            lines += [f"  {band.band.label}: unavailable — {safe_text(band.reason or '', SENTENCE_MAX)}", ""]
            continue
        label = (
            "candidate recommendation"
            if band.status is ChannelPlanStatus.RECOMMENDED
            else "no measured own-AP improvement"
        )
        lines.append(f"  {band.band.label}: {label} ({_search_note(band.method, plan.search_budget)})")
        lines.append(
            f"    Consequential own AP overlaps: {band.own_conflicts_before} → {band.own_conflicts_after}; "
            f"signal proxy: {band.own_pressure_before} → {band.own_pressure_after}"
        )
        lines.append(
            f"    Visible foreign BSS overlaps: {band.foreign_overlaps_before} → {band.foreign_overlaps_after}"
        )
        if (
            band.possible_power_pressure_after is not None
            and band.own_pressure_after is not None
            and band.possible_power_pressure_after > band.own_pressure_after
        ):
            lines.append(
                f"    Possible pressure with higher channel power: up to {band.possible_power_pressure_after} "
                "(ceiling, not measured)"
            )
        for assignment in band.assignments:
            lines.append(
                f"    {name(assignment.ap)}: ch {assignment.current} → {assignment.proposed} "
                f"({assignment.width_mhz} MHz)"
            )
        for opportunity in band.power_opportunities:
            cac = f", DFS CAC {opportunity.cac_seconds} s" if opportunity.cac_seconds is not None else ""
            lines.append(
                f"    Downlink power trial for {name(opportunity.ap)}: ch {opportunity.current_channel} "
                f"→ {opportunity.candidate_channel}, current {opportunity.current_dbm} dBm, "
                f"candidate ceiling {opportunity.candidate_ceiling_dbm} dBm "
                f"(up to +{opportunity.candidate_ceiling_dbm - opportunity.current_dbm} dB; "
                f"{opportunity.overlapping_peers} measured AP overlap(s){cac})"
            )
        if band.power_opportunities:
            lines.append(
                Sentence("    Trial only: AP TX does not improve client uplink; verify both directions after a change.")
            )
        for gap in band.data_gaps:
            lines.append(f"    Note: {safe_text(gap, SENTENCE_MAX)}")
        lines.append("")
    lines.append(
        Sentence("  Re-run after a channel change; DFS moves and channel-specific power limits can change the result.")
    )
    lines.append("")
    return lines


def _scan_passes(report: SiteReport) -> str:
    if report.scan.state is ScanState.NOT_CONFIGURED:
        return "no scan configured"
    skipped = " (scans skipped)" if report.scan.state is ScanState.SKIPPED else ""
    return f"{report.scan_passes}{skipped}"


def _no_change_verdict(report: SiteReport, *, overview: bool) -> str:
    """The verdict of a report without a pending change; it is qualified wherever the evidence is incomplete."""
    incomplete = (
        report.partial
        or report.scan.state is not ScanState.SCANNED
        or not report.scan.scanned
        or any(not band.outcome.carries_recommendation for ap in report.aps for band in ap.bands)
    )
    if not incomplete:
        return "No changes recommended."
    return "No changes recommended in the available data" + ("; see Data quality." if overview else ".")


def _footer(report: SiteReport) -> list[str]:
    client_power = "a typical client power (`rf.client_tx_dbm`)"
    if report.rf.client_tx_dbm_5g_upper is not None:
        client_power = "an assumed client power (`rf.client_tx_dbm` or `rf.client_tx_dbm_5g_upper` by channel)"
    return [Sentence(f"  {SCOPE_NOTE.format(client_power=client_power)}"), ""]


# --- the result and the transmit-power table --------------------------------------------------------------------

RESULT_ROW = "Result"
EXIT_ROW = "Exit"
TOP_NOTE_ROW = "Top note"
# The top note of the result block takes at most this many lines, so the block and the start of the transmit-power
# table stay inside the first 24 lines of a default terminal; a longer note ends in a pointer to its full text.
TOP_NOTE_LINES = 2
EVIDENCE_HINT = "Full evidence: run with --details."
RERUN_HINT = "After applying changes, run the tool again."


def _result_sentences(report: SiteReport, *, details: bool) -> str:
    changes, failed, waiting = report.actionable_changes, report.failed_checks, report.waiting_items
    channel_change = report.extended_channel_plan is not None and report.extended_channel_plan.has_changes
    sentences: list[str] = []
    if changes or failed:
        sentences.append(
            f"{changes} pending setting change(s) ({report.pending_tx_changes} transmit power) and {failed} failed "
            "WLAN check(s)."
        )
    if channel_change:
        sentences.append("A site-wide channel change is proposed below.")
    if waiting:
        sentences.append(f"{waiting} further item(s) wait until the proposed changes are applied.")
    if changes or failed or channel_change or waiting:
        sentences.append(RERUN_HINT)
    elif details and any(f.severity in (Severity.ADVISORY, Severity.WARNING, Severity.ERROR) for f in report.findings):
        sentences.append("No setting changes recommended; RF findings below still need review.")
    else:
        sentences.append(_no_change_verdict(report, overview=not details))
    if not details:
        sentences.append(EVIDENCE_HINT)
    return " ".join(sentences)


def _top_note(notes: Sequence[_Note], pointer: str, width: int | None) -> str | None:
    """The most severe note (the first of equal severity), whole when it fits `TOP_NOTE_LINES` lines of the result block
    and cut at a word, with a pointer to the rest, when it does not."""
    if not notes:
        return None
    text = min(notes, key=lambda note: _SEVERITY_ORDER[note.severity]).text
    if width is None or _fold(_labeled(TOP_NOTE_ROW, text), width).count("\n") < TOP_NOTE_LINES:
        return text
    words = text.split(" ")
    for count in range(len(words) - 1, 0, -1):
        candidate = f"{' '.join(words[:count])}… ({pointer})"
        if _fold(_labeled(TOP_NOTE_ROW, candidate), width).count("\n") < TOP_NOTE_LINES:
            return candidate
    return f"({pointer})"


def _result_block(
    report: SiteReport,
    status: SiteStatus,
    exit_code: int,
    steps: TrustStepContext,
    notes: Sequence[_Note],
    width: int | None,
    *,
    details: bool,
) -> list[str]:
    """What the run came to, directly after the site header: the counts and what to do next, why the run exits as it
    does, and the most important note."""
    rows = [(RESULT_ROW, _result_sentences(report, details=details))]
    note = exit_note(status, exit_code, steps)
    if note is not None:
        rows.append((EXIT_ROW, note))
    top = _top_note(notes, "see the findings below" if details else "see Notes", width)
    if top is not None:
        rows.append((TOP_NOTE_ROW, top))
    return _header(*rows[0], *rows[1:])


# Each column is as wide as its widest value: a band label (`2.4 GHz`), a mode name, the parser's largest power
# (`40 dBm`) and EIRP (power plus antenna gain, `70 dBm`), `Custom 40 dBm` for the target and the column titles.
TX_INDENT = 4
TX_MARK_CELLS = 2
TX_BAND = 7
TX_MODE = 6
TX_SET = 6
TX_EFFECTIVE = 9
TX_EIRP = 6
TX_TARGET = 13
TX_TARGET_EIRP = 6
TX_GAPS = 7
# The access point column takes what the line has left, so a wider column elsewhere fails the width test and does not
# push a row past the width.
TX_AP = (
    WIDTH
    - (TX_INDENT + TX_MARK_CELLS + TX_GAPS)
    - (TX_BAND + TX_MODE + TX_SET + TX_EFFECTIVE + TX_EIRP + TX_TARGET + TX_TARGET_EIRP)
)
TX_NONE = "none"
# Left-aligned text columns and right-aligned number columns: the table's cells in order, by width and alignment.
_TX_COLUMNS: tuple[tuple[int, bool], ...] = (
    (TX_AP, False),
    (TX_BAND, False),
    (TX_MODE, False),
    (TX_SET, True),
    (TX_EFFECTIVE, True),
    (TX_EIRP, True),
    (TX_TARGET, True),
    (TX_TARGET_EIRP, True),
)
_TX_TITLES = ("Access point", "Band", "Mode", "Set", "Effective", "EIRP", "Mode, set", "EIRP")
_TX_GROUPS = ("", "", "Now", "", "", "", "Target", "")


def _padded(text: str, cells: int, *, right: bool) -> str:
    gap = " " * max(0, cells - cell_width(text))
    return gap + text if right else text + gap


def _tx_line(mark: str, cells: Sequence[str], *, aligned: bool = True) -> str:
    body = " ".join(
        _padded(text, width, right=right and aligned) for text, (width, right) in zip(cells, _TX_COLUMNS, strict=True)
    )
    return f"{' ' * TX_INDENT}{mark:<{TX_MARK_CELLS}}{body}".rstrip()


def _dbm(value: int | None) -> str:
    return TX_NONE if value is None else f"{value} dBm"


def _effective_eirp(tx: TxSummaryReport) -> int | None:
    usable = _usable_dbm(tx)
    if usable is None or tx.antenna_gain_dbi is None:
        return None
    return usable + tx.antenna_gain_dbi


def _tx_mode(band: BandReport) -> str:
    return TX_NONE if band.tx.mode is None else band.tx.mode.value.capitalize()


def _tx_set(band: BandReport) -> str:
    tx = band.tx
    return _dbm(tx.configured_dbm if tx.mode in (None, TxPowerMode.CUSTOM) else None)


def _tx_target(band: BandReport, rec: Recommendation | None) -> tuple[str, str]:
    """The target cell, which keeps the instruction "switch to Custom and set N": `Custom 23 dBm` for a radio that is
    not Custom now, `23 dBm` for one that is; and the EIRP the target implies."""
    if rec is None or not rec.is_change:
        return TX_NONE, TX_NONE
    target = f"{rec.recommended} dBm" if band.tx.mode is TxPowerMode.CUSTOM else f"Custom {rec.recommended} dBm"
    return target, _dbm(_target_eirp_dbm(rec, band.tx.antenna_gain_dbi))


def _tx_note(band: BandReport, rec: Recommendation | None) -> str | None:
    """The one line under a row: why the row holds, why it has no recommendation, what it waits for, or that its
    headroom is unverified."""
    if rec is None:
        return MISSING_PRECONDITION.get(band.outcome, NO_RECOMMENDATION)
    if rec.deferred_by is not None:
        return _WAITS_FOR[rec.deferred_by]
    if rec.kind is RecommendationKind.HELD:
        return f"no change: {safe_text(rec.reason, SENTENCE_MAX)}"
    if rec.is_change and rec.unverified_headroom:
        return UNVERIFIED_ROW_NOTE
    return None


def _tx_table(report: SiteReport, label: Callable[[str], str]) -> list[str]:
    """One row per access point and band, so the numbers of different access points can be compared by eye."""
    rows: list[str] = []
    caveat = False
    for ap in report.aps:
        for band in ap.bands:
            rec = {r.setting: r for r in band.recommendations}.get(TX_POWER)
            tx = band.tx
            target, target_eirp = _tx_target(band, rec)
            mark = INFO_MARK if rec is None else KIND_MARK[rec.kind]
            cells = [
                _tx_mode(band),
                _tx_set(band),
                _dbm(tx.effective_dbm),
                _dbm(_effective_eirp(tx)),
                target,
                target_eirp,
            ]
            ap_label = label(ap.name)
            if cell_width(ap_label) > TX_AP:
                rows.append(f"{' ' * TX_INDENT}{mark:<{TX_MARK_CELLS}}{ap_label}")
                rows.append(_tx_line("", ["", band.band.label, *cells]))
            else:
                rows.append(_tx_line(mark, [ap_label, band.band.label, *cells]))
            note = _tx_note(band, rec)
            if note is not None:
                rows.append(Sentence(f"{' ' * (TX_INDENT + TX_MARK_CELLS)}{note}"))
            caveat = caveat or note == UNVERIFIED_ROW_NOTE
    if not rows:
        return []
    header = [_tx_line("", _TX_GROUPS, aligned=False), _tx_line("", _TX_TITLES)]
    lines = [RULE, "  Transmit Power", RULE, "", *header, *rows, ""]
    if caveat:
        lines += [Sentence(f"  {HEADROOM_CAVEAT}"), ""]
    return lines


class _Labels:
    """How the summary names an access point: the shortened name, plus the MAC's last bytes when two names
    shorten to the same text (the summary has no MAC column to tell them apart)."""

    def __init__(self, report: SiteReport) -> None:
        shortened = {ap.name: name(ap.name) for ap in report.aps}
        counts = Counter(shortened.values())
        self._labels = {
            ap.name: shortened[ap.name] if counts[shortened[ap.name]] == 1 else f"{shortened[ap.name]} [{ap.mac[-5:]}]"
            for ap in report.aps
        }

    def __call__(self, ap_name: str) -> str:
        return self._labels.get(ap_name) or name(ap_name)


_SEVERITY_ORDER = {Severity.ERROR: 0, Severity.WARNING: 1, Severity.ADVISORY: 2, Severity.INFO: 3}


def _summary_findings(report: SiteReport, label: Callable[[str], str]) -> list[_Note]:
    coverage: dict[tuple[Band | None, tuple[str, str]], Severity] = {}
    overlap: dict[tuple[Band | None, tuple[str, str]], Severity] = {}
    reuse: dict[Band, Finding] = {}
    other: list[Finding] = []
    for finding in report.findings:
        if finding.severity not in (Severity.ADVISORY, Severity.WARNING, Severity.ERROR):
            continue
        if finding.code == "neighbors_asymmetric":
            continue
        if finding.code in ("coverage_gap", "cochannel_heard", "channel_overlap") and finding.peers:
            target = coverage if finding.code == "coverage_gap" else overlap
            for peer in finding.peers:
                key = (finding.band, (min(finding.subject, peer), max(finding.subject, peer)))
                if key not in target or _SEVERITY_ORDER[finding.severity] < _SEVERITY_ORDER[target[key]]:
                    target[key] = finding.severity
        elif finding.code == "channel_reuse_infeasible" and finding.band is not None:
            reuse[finding.band] = finding
        else:
            other.append(finding)
    lines: list[_Note] = []
    if report.scan.state is ScanState.SKIPPED:
        lines.append(_Note(Severity.INFO, f"{INFO_MARK} Neighbor RF was not evaluated without a scan."))
    elif report.scan.state is ScanState.NOT_CONFIGURED:
        lines.append(
            _Note(Severity.INFO, f"{INFO_MARK} Neighbor RF was not evaluated: no neighbor pair is configured.")
        )
    if report.extended_channel_plan is not None:
        unchanged = [
            plan.band.label
            for plan in report.extended_channel_plan.bands
            if plan.status is ChannelPlanStatus.NO_IMPROVEMENT
        ]
        if unchanged:
            lines.append(
                _Note(
                    Severity.INFO,
                    f"{INFO_MARK} Channel plan: no measured improvement on {', '.join(unchanged)} at current widths.",
                )
            )
    for band in Band:
        pairs = sorted((pair, severity) for (found_band, pair), severity in coverage.items() if found_band is band)
        if pairs:
            members = ", ".join(f"{label(a)} / {label(b)}" for (a, b), _ in pairs)
            worst = min((s for _, s in pairs), key=_SEVERITY_ORDER.__getitem__)
            lines.append(
                _Note(
                    worst, f"{SEVERITY_MARK[worst]} {band.label} coverage/roaming gaps: {members}; verify with clients."
                )
            )
    for band in Band:
        pairs = sorted((pair, severity) for (found_band, pair), severity in overlap.items() if found_band is band)
        if pairs:
            members = ", ".join(f"{label(a)} / {label(b)}" for (a, b), _ in pairs)
            worst = min((s for _, s in pairs), key=_SEVERITY_ORDER.__getitem__)
            lines.append(_Note(worst, f"{SEVERITY_MARK[worst]} {band.label} channel overlap: {members}."))
    for band in sorted(reuse, key=lambda value: value.value):
        finding = reuse[band]
        lines.append(
            _Note(
                finding.severity,
                f"{SEVERITY_MARK[finding.severity]} {band.label}: {safe_text(finding.message, SENTENCE_MAX)}",
            )
        )
    other.sort(key=lambda finding: _SEVERITY_ORDER[finding.severity])
    for finding in other[:6]:
        band_label = f" {finding.band.label}" if finding.band is not None else ""
        peers = f" [{', '.join(label(peer) for peer in finding.peers)}]" if finding.peers else ""
        lines.append(
            _Note(
                finding.severity,
                f"{SEVERITY_MARK[finding.severity]} {label(finding.subject)}{band_label}: "
                f"{safe_text(finding.message, SENTENCE_MAX)}{peers}",
            )
        )
    if len(other) > 6:
        lines.append(_Note(Severity.INFO, f"{INFO_MARK} {len(other) - 6} further findings: run with --details."))
    return lines


def _summary_evidence(report: SiteReport, label: Callable[[str], str], steps: TrustStepContext) -> list[str]:
    lines: list[str] = []
    if report.scan.state is ScanState.SKIPPED:
        lines.append("Neighbor scans skipped; RF recommendations are unavailable.")
    elif report.scan.state is ScanState.NOT_CONFIGURED:
        lines.append("No scan ran: RF recommendations need neighbor pairs (docs/WALKTHROUGH.md section 3).")
    elif not report.scan.scanned:
        offline = sum(1 for ap in report.aps if ap.configured and ap.state is DeviceState.DISCONNECTED)
        causes = [
            f"{count} {cause}"
            for count, cause in ((len(report.scan.unknown_names), "absent from the controller"), (offline, "offline"))
            if count
        ]
        because = f" ({', '.join(causes)})" if causes else ""
        lines.append(f"No access point was scanned{because}.")
    else:
        successes = sum(report.scan.successes_by_ap.values())
        expected = len(report.scan.scanned) * report.scan.passes
        aps = len(report.scan.scanned)
        lines.append(
            f"Scan: {successes}/{expected} AP scans successful (access points: {aps}, passes: {report.scan.passes})."
        )
    for ap_name, failures in report.scan.failures_by_ap.items():
        if failures:
            lines.append(f"Scan failed on {label(ap_name)}: {len(failures)} pass(es) ({failure_words(failures)}).")
    lines += _failure_steps(report, steps)
    for ap_name in report.scan.unknown_names:
        lines.append(f"Configured neighbor {label(ap_name)} is absent from the controller.")
    if report.partial_reasons:
        reasons = ", ".join(r.words for r in report.partial_reasons)
        lines.append(f"Partial result ({reasons}).")
    unevaluated = sorted(
        {check_label(c.code) for c in report.checks if c.status in (CheckStatus.INCOMPLETE, CheckStatus.NOT_EVALUABLE)}
    )
    if unevaluated:
        lines.append(f"WLAN checks that could not be evaluated: {', '.join(unevaluated)}.")
    if report.field_problems:
        lines.append(f"{len(report.field_problems)} controller fields could not be used.")
    if report.unparsable:
        lines.append(f"{len(report.unparsable)} controller devices could not be evaluated.")
    asymmetric = sum(1 for finding in report.site_findings if finding.code == "neighbors_asymmetric")
    if asymmetric:
        lines.append(f"{asymmetric} neighbor links are configured in one direction; both are evaluated.")
    if report.extended_channel_plan is not None:
        gaps = {
            gap for plan in report.extended_channel_plan.bands for gap in plan.data_gaps if gap != BEACON_EVIDENCE_GAP
        }
        lines.extend(safe_text(gap, SENTENCE_MAX) for gap in sorted(gaps))
        unavailable: dict[str, list[str]] = {}
        for plan in report.extended_channel_plan.bands:
            if plan.status is ChannelPlanStatus.UNAVAILABLE:
                unavailable.setdefault(plan.reason or "unknown reason", []).append(plan.band.label)
        lines.extend(
            f"Channel plan unavailable ({', '.join(bands)}): {safe_text(reason, SENTENCE_MAX)}"
            for reason, bands in unavailable.items()
        )
    if report.scan.state is ScanState.SCANNED and report.scan.scanned:
        lines.append("AP beacon readings do not establish client roaming or channel airtime.")
    return lines


def _overview_wlans(report: SiteReport) -> list[str]:
    """The WLANs as the controller UI lists them; a setting's path is named only where it is hard to find."""
    lines: list[str] = []
    roaming = {r.wlan: r for r in report.roaming}
    for finding in report.compliance.findings:
        lines.append(_finding_line(finding, "  ", with_subject=True))
    if report.compliance.findings:
        lines.append("")
    for evaluation in report.compliance.evaluations:
        lines += _header("WLAN", _wlan_title(evaluation))
        for check in in_ui_order(evaluation.checks, lambda item: item.code):
            summary = roaming.get(evaluation.wlan) if check.code == "roaming_assistant" else None
            more = len(summary.reasons) - 1 if summary is not None and _reasons_in_check(check, summary) else 0
            lines += _check_line(check, hints_only=True, more_reasons=more)
        for finding in evaluation.findings:
            lines.append(_finding_line(finding))
        lines.append("")
    return lines


def _item(mark: str, label: str, value: str, label_cells: int) -> Row:
    prefix = f"    {mark} {label:<{label_cells}} "
    return Row(prefix + value, cell_width(prefix))


def _row(mark: str, label: str, value: str) -> Row:
    return _item(mark, label, value, LABEL)


def _overview_channel(band: BandReport, plan: BandChannelPlan | None, assignment: ChannelAssignment | None) -> str:
    channel = _channel_text(band)
    observed = channel + (" (auto)" if band.channel_auto and band.channel is not None else "")
    if band.dfs:
        observed += ", DFS"
    if band.configured_channel is not None and band.configured_channel != band.channel:
        observed += f", configured {band.configured_channel}"
    if plan is None:
        return _row(INFO_MARK, "Channel", observed)
    if plan.status is ChannelPlanStatus.UNAVAILABLE:
        return _row(INFO_MARK, "Channel", f"{observed}; plan unavailable")
    if plan.status is ChannelPlanStatus.NO_IMPROVEMENT:
        return _row(INFO_MARK, "Channel", f"{observed}; no change proposed")
    if assignment is None:
        return _row(INFO_MARK, "Channel", f"{observed}; not in site-wide plan")
    pin = "set fixed " if band.channel_auto else ""
    if assignment.current != assignment.proposed:
        return _row(CHANGE_MARK, "Channel", f"{observed} → {pin}{assignment.proposed} (site-wide candidate)")
    if band.channel_auto:
        return _row(CHANGE_MARK, "Channel", f"{observed}; set fixed {assignment.proposed} to keep the site-wide plan")
    return _row(CONFIRMED_MARK, "Channel", f"{observed}; keep in site-wide plan")


def _overview_setting(rec: Recommendation | None, label: str, value: str) -> list[str]:
    if rec is None:
        return [_row(INFO_MARK, label, value)]
    lines: list[str] = [_row(KIND_MARK[rec.kind], label, value)]
    if rec.deferred_by is not None:
        lines.append(f"        {_WAITS_FOR[rec.deferred_by]}")
    return lines


def _overview_band(band: BandReport, plan: BandChannelPlan | None, assignment: ChannelAssignment | None) -> list[str]:
    recs = {rec.setting: rec for rec in band.recommendations}
    min_rec = recs.get(MIN_RSSI)
    if min_rec is None:
        min_value = f"{_min_rssi_state_text(band.min_rssi)}; {_min_rssi_missing(band)}"
    else:
        min_value = _min_rssi_value(min_rec, band.min_rssi)
        if band.assumed_client_tx_dbm is not None:
            min_value += f"; assumed client TX {band.assumed_client_tx_dbm} dBm"
    width = f"{band.width_mhz} MHz" if band.width_mhz is not None else "unknown"
    return [
        f"  {band.band.label}",
        _row(INFO_MARK, "Channel Width", width),
        _overview_channel(band, plan, assignment),
        *_overview_setting(min_rec, "Minimum RSSI", min_value),
        "",
    ]


def _overview_aps(report: SiteReport) -> list[str]:
    label = _Labels(report)
    plan = report.extended_channel_plan
    by_band = {item.band: item for item in plan.bands} if plan is not None else {}
    by_ap_band = (
        {(item.band, assignment.ap): assignment for item in plan.bands for assignment in item.assignments}
        if plan is not None
        else {}
    )
    lines: list[str] = []
    for ap in report.aps:
        model = f" ({safe_text(ap.model)})" if ap.model is not None else ""
        lines += _header("AP", f"{label(ap.name)}{model}")
        if ap.state is DeviceState.DISCONNECTED:
            lines += ["    offline — no radio statistics", ""]
            continue
        for band in ap.bands:
            lines += _overview_band(band, by_band.get(band.band), by_ap_band.get((band.band, ap.name)))
        if not ap.bands:
            lines += ["    no evaluated radios", ""]
        for finding in ap.findings:
            if finding.code == "band_detected_not_evaluated" and finding.band is not None:
                lines += [f"    {finding.band.label} detected, not evaluated", ""]
    for device in report.unparsable:
        ref = name(device.name) if device.name is not None else (device.mac or "unknown device")
        lines += [f"  {ref}: setup unavailable ({safe_text(device.reason, SENTENCE_MAX)})", ""]
    return lines


def _overview_plan(report: SiteReport) -> list[str]:
    plan = report.extended_channel_plan
    if plan is None or not plan.has_changes:
        return []
    lines = ["  Channel plan"]
    for item in plan.bands:
        if not item.has_changes:
            continue
        lines.append(
            f"    {item.band.label} ({_search_note(item.method, plan.search_budget)}): "
            f"own AP overlaps {item.own_conflicts_before} → "
            f"{item.own_conflicts_after}, signal proxy {item.own_pressure_before} → {item.own_pressure_after}"
        )
        if item.own_conflicts_after:
            lines.append(f"      {item.own_conflicts_after} own AP overlap(s) remain after this plan.")
    labels = ", ".join(item.band.label for item in plan.bands if item.has_changes)
    advice = (
        "transmit power, Minimum RSSI or Handoff Suggestions (802.11v)"
        if Band.GHZ_5 in {item.band for item in plan.bands if item.has_changes}
        else "transmit power or Minimum RSSI"
    )
    lines += [
        Sentence(f"    Apply the complete assignment for {labels}, then re-run before setting {advice} there."),
        "",
    ]
    return lines


def _packed(label: str, items: Sequence[str]) -> list[str]:
    """`items` joined by commas under `label`, folded between items so no line is wider than the report width."""
    indent = " " * (2 + len(label) + 1)
    lines: list[str] = []
    current = f"  {label}"
    for position, item in enumerate(items):
        piece = f"{item}," if position < len(items) - 1 else item
        if cell_width(current) + 1 + cell_width(piece) > WIDTH and current.strip() != label:
            lines.append(current)
            current = indent + piece
        else:
            current += f" {piece}"
    return [*lines, current]


def _legend(*, details: bool) -> list[str]:
    lines = _packed("Marks:", [f"{meaning} {mark}" for mark, meaning in MARK_MEANING.items()])
    if details:
        lines += _packed("Neighbor table:", [f"{meaning} {mark}" for mark, meaning in NEIGHBOR_MARK_MEANING.items()])
    return [*lines, *_packed("Terms:", [f"{short} {long}" for short, long in GLOSSARY.items()]), ""]


def render_overview(
    report: SiteReport, width: int | None = WIDTH, *, steps: TrustStepContext, status: SiteStatus, exit_code: int
) -> str:
    """The default text report: the result first, the transmit power of every access point in one table, the WLANs and
    the access points laid out like the controller UI, then what the scan found and how complete the data is.
    `--details` prints the complete report instead."""
    label = _Labels(report)
    notes = _summary_findings(report, label)
    lines: list[str] = [""]
    lines += _site_header(report)
    lines += _result_block(report, status, exit_code, steps, notes, width, details=False)
    lines += _tx_table(report, label)
    lines += _overview_wlans(report)
    lines += _overview_aps(report)
    lines += _overview_plan(report)
    if notes:
        lines += ["  Notes:", *(f"    {note.text}" for note in notes), ""]
    lines += ["  Data quality:", *(f"    {item}" for item in _summary_evidence(report, label, steps)), ""]
    lines += _legend(details=False)
    if width is None:
        return "\n".join(lines) + "\n"
    return "\n".join(_fold(line, width) for line in lines) + "\n"


def render_report(
    report: SiteReport, width: int | None = WIDTH, *, steps: TrustStepContext, status: SiteStatus, exit_code: int
) -> str:
    """The complete text report: the result first, then the transmit-power table, the environment, the WLANs, the
    access points and the evidence. `status` and `exit_code` are the site's verdict and the run's exit code, as the
    result block says them; `width` folds longer lines (None keeps every line whole)."""
    label = _Labels(report)
    lines: list[str] = [""]
    lines += _site_header(report)
    lines += _result_block(report, status, exit_code, steps, _summary_findings(report, label), width, details=True)
    lines += _tx_table(report, label)
    lines += _environment(report)
    for finding in report.site_findings:
        lines.append(_finding_line(finding, "  ", with_subject=True))
    if report.site_findings:
        lines.append("")
    lines += _ap_setup(report)
    lines += _wlans(report)
    for ap in report.aps:
        lines += _ap(ap)
    lines += _groups(report)
    lines += _scan(report, steps)
    lines += _channel_plan(report)
    if report.unparsable:
        for device in report.unparsable:
            unusable = safe_text(device.name) if device.name is not None else (device.mac or "unknown device")
            lines.append(f"  {ERROR_MARK} {unusable}: not usable ({safe_text(device.reason, SENTENCE_MAX)})")
        lines.append("")
    # One problem per line: the block is split before folding, or the fold would run it into a paragraph.
    lines += render_problems(report.field_problems).rstrip("\n").splitlines()
    if report.field_problems:
        lines.append("")
    lines += _footer(report)
    lines += _legend(details=True)
    if width is None:
        return "\n".join(lines) + "\n"
    return "\n".join(_fold(line, width) for line in lines) + "\n"


_BLANK_RUNS = re.compile(r"([\t\n\x0b\x0c\r ]+)")
_COMMAND_SPAN = re.compile(rf"`{re.escape(PROGRAM)} [^`]*`")
_UNIT_WORD = re.compile(r"(?:dBm|dBi|dB|MHz|GHz|Mbps|%|s)(?!\w)")


def _holds_together(line: str, start: int, end: int) -> bool:
    """The blank run `line[start:end]` stays whole when a break there would part a number from its unit (`24 dBm`) or
    a pair from its separator (`AP-3 / AP-4`: the slash leads the continuation, never ends the line)."""
    if start > 0 and line[start - 1].isdigit() and _UNIT_WORD.match(line, end):
        return True
    return start >= 2 and line[start - 1] == "/" and line[start - 2].isspace()


def _glue_marks(line: str) -> tuple[str, list[str]]:
    """Folding must never break before a report mark: a name like `x ✗ Minimum RSSI` would otherwise open a
    continuation line exactly like a check line. Every blank run whose first visible character (blanks,
    invisible leaders and combining marks skipped, as in `safe_line_start`) is a mark, and every run that
    `_holds_together`, becomes NUL for the wrap — NUL never survives `safe_text` — and `_chunks` restores the
    original blanks. A command the report prints for a person to paste (a span in backticks that starts with the
    program) is never folded: a line break inside a quoted path would name another file."""
    glued: list[str] = []
    blanks: list[str] = []
    command_blanks = {
        position
        for span in _COMMAND_SPAN.finditer(line)
        for position in range(span.start(), span.end())
        if line[position].isspace()
    }
    index = 0
    while index < len(line):
        if index in command_blanks:
            blanks.append(line[index])
            glued.append("\x00")
            index += 1
            continue
        if not line[index].isspace():
            glued.append(line[index])
            index += 1
            continue
        end = index
        while end < len(line) and hides_nothing(line[end]):
            end += 1
        run = line[index:end]
        if end < len(line) and (line[end] in REPORT_MARKS or _holds_together(line, index, end)):
            blanks.extend(char for char in run if char.isspace())
            run = "".join("\x00" if char.isspace() else char for char in run)
        glued.append(run)
        index = end
    return "".join(glued), blanks


def _chunks(line: str) -> list[str]:
    """The words and the blank runs of `line`, in order, with the blanks `_glue_marks` held back put in again."""
    glued, blanks = _glue_marks(line)
    restored = iter(blanks)
    return [
        "".join(next(restored) if char == "\x00" else char for char in part)
        for part in _BLANK_RUNS.split(glued)
        if part
    ]


def _fold(line: str, width: int) -> str:
    """A line wider than `width` terminal cells continues on the next line under its value column when it is a `Row`,
    at its own leading whitespace when it is a `Sentence` and two columns past its leading whitespace otherwise — so a
    continuation can never be mistaken for a new item. A word wider than the room stays whole, so its line overruns:
    the reader pastes a name back into a command."""
    if cell_width(line) <= width:
        return line
    indent = len(line) - len(line.lstrip(" "))
    hanging = line.column if isinstance(line, Row) else indent + (0 if isinstance(line, Sentence) else 2)
    chunks = _chunks(line)
    chunks.reverse()
    lines: list[str] = []
    while chunks:
        room = width - hanging if lines else width
        if lines and not chunks[-1].strip():
            chunks.pop()
        taken: list[str] = []
        used = 0
        while chunks and used + cell_width(chunks[-1]) <= room:
            used += cell_width(chunks[-1])
            taken.append(chunks.pop())
        if chunks and not any(part.strip() for part in taken):
            taken.append(chunks.pop())
        if taken and not taken[-1].strip():
            taken.pop()
        if taken:
            lines.append((" " * hanging if lines else "") + "".join(taken))
    return "\n".join(lines)
