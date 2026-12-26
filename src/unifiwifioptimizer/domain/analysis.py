"""The vocabulary the analysis speaks and the report carries: outcome classes, the reasons a neighbor
reading can be missing, where a reading came from, why a run is partial, and how a roaming threshold was
capped. These live in the domain so the report model can name them without importing the layers that
compute them (the report is data; `rf` and `analysis` import this module, never the other way round)."""

from dataclasses import dataclass
from enum import StrEnum


class ChannelPlanMethod(StrEnum):
    EXACT = "exact"
    HEURISTIC = "heuristic"


class ReadingSource(StrEnum):
    """`MEASURED`: the peer's scan heard this access point. `RECIPROCITY`: the peer did not, but this access
    point heard the peer, and the reverse reading is predicted from the power difference (same path loss in
    both directions)."""

    MEASURED = "measured"
    RECIPROCITY = "reciprocity"


class MissingReason(StrEnum):
    """Why a neighbor cell has no reading, in priority order from the most to the least fundamental."""

    SCAN_SKIPPED = "scan_skipped"
    SELF_OFFLINE = "self_offline"
    PEER_OFFLINE = "peer_offline"
    PEER_UNKNOWN = "peer_unknown"
    SELF_DFS_WAIT = "self_dfs_wait"
    PEER_DFS_WAIT = "peer_dfs_wait"
    PEER_NO_RADIO = "peer_no_radio"
    PEER_INTERFACE_DOWN = "peer_interface_down"
    PEER_SCAN_FAILED = "peer_scan_failed"
    PEER_SCAN_EMPTY = "peer_scan_empty"
    NO_DFS_EVIDENCE = "no_dfs_evidence"
    NOT_SIGHTED = "not_sighted"

    @property
    def words(self) -> str:
        return self.value.replace("_", " ")


class BandTxOutcome(StrEnum):
    """The row of the transmit-power decision table that applied to one radio."""

    SCAN_SKIPPED = "scan_skipped"
    OFFLINE = "offline"
    DFS_WAIT = "dfs_wait"
    # Row 4: the controller's power values are missing or not usable (usable: above 0 dBm and inside the setting range).
    NOT_EVALUABLE = "not_evaluable"
    # Row 5: no configured neighbor has a radio on this band.
    NO_PEERS = "no_peers"
    # Row 7: configured neighbors exist, none of them could be evaluated.
    NO_EVALUABLE_NEIGHBOR = "no_evaluable_neighbor"
    NO_SIGHTING = "no_sighting"
    IN_CORRIDOR = "in_corridor"
    IN_CORRIDOR_PARTIAL = "in_corridor_partial"
    COVERAGE_GAP = "coverage_gap"
    RAISE_TO_MAXIMUM = "raise_to_maximum"
    TOO_STRONG_AT_MINIMUM = "too_strong_at_minimum"
    REDUCTION_BLOCKED = "reduction_blocked"
    OUT_OF_CORRIDOR = "out_of_corridor"

    @property
    def carries_recommendation(self) -> bool:
        """Whether the row always yields a transmit-power recommendation; the others state why there is none."""
        return self not in _WITHOUT_RECOMMENDATION


_WITHOUT_RECOMMENDATION = frozenset(
    {
        BandTxOutcome.SCAN_SKIPPED,
        BandTxOutcome.OFFLINE,
        BandTxOutcome.DFS_WAIT,
        BandTxOutcome.NOT_EVALUABLE,
        BandTxOutcome.NO_PEERS,
        BandTxOutcome.NO_EVALUABLE_NEIGHBOR,
    }
)


class PartialReason(StrEnum):
    """What made a run a partial success (exit code 6): a finding in the report, never an abort."""

    AP_UNPARSABLE = "ap_unparsable"
    AP_NOT_FOUND = "ap_not_found"
    SCAN_FAILED = "scan_failed"
    BAND_EMPTY = "band_empty"
    BAND_FAILED = "band_failed"
    INTERFACE_DOWN = "interface_down"
    AP_NAME_DUPLICATE = "ap_name_duplicate"

    @property
    def words(self) -> str:
        return self.value.replace("_", " ")


class WlanRoamingStatus(StrEnum):
    """Whether a WLAN's Handoff Suggestions (802.11v) threshold could be derived."""

    OK = "ok"
    INCOMPLETE = "incomplete"
    NOT_APPLICABLE_SINGLE_AP = "not_applicable_single_ap"
    NOT_APPLICABLE_NO_5G = "not_applicable_no_5g"


class NeighborMarker(StrEnum):
    """How a neighbor's reading relates to the corridor after the recommended change."""

    # Below the corridor before the change, at its lower edge or above after (the weakest neighbor sets the change).
    BELOW_FIXED = "below_fixed"
    # Below the corridor even after the change: a coverage gap towards this neighbor.
    BELOW_UNFIXABLE = "below_unfixable"
    # Above the corridor even at the radio minimum: only placement or a disabled band helps.
    ABOVE_UNFIXABLE = "above_unfixable"


class MissDirection(StrEnum):
    """Which reading(s) of a configured pair are missing."""

    BOTH = "both"
    A_TO_B = "a_to_b"
    B_TO_A = "b_to_a"


class RoamingCap(StrEnum):
    """How the weakest neighbor bounded a Handoff Suggestions (802.11v) threshold."""

    NONE = "none"
    # The weakest neighbor minus the margin pulled the threshold below the default, at or above the floor.
    MARGIN = "capped_by_margin"
    # The weakest neighbor minus the margin fell below the floor and was clamped to it.
    FLOOR = "capped_by_floor"


class MaxSource(StrEnum):
    """Where an effective maximum comes from, strongest evidence first."""

    DEMONSTRATED = "demonstrated"
    REPORTED = "reported"
    MODEL = "model"


class MaxReason(StrEnum):
    """Why no reported ceiling stands behind a model maximum."""

    NOT_SCANNED = "not_scanned"
    SCAN_FAILED = "scan_failed"
    NO_TABLE = "no_table"
    UNSTABLE = "unstable"
    CHANNEL_MISMATCH = "channel_mismatch"
    NO_LIMIT = "no_limit"
    NO_ANTENNA_GAIN = "no_antenna_gain"
    REFUTED = "refuted"

    @property
    def words(self) -> str:
        return {
            MaxReason.NOT_SCANNED: "no scan ran",
            MaxReason.SCAN_FAILED: "no scan of this access point succeeded",
            MaxReason.NO_TABLE: "no per-channel limits reported",
            MaxReason.UNSTABLE: "scan passes disagree",
            MaxReason.CHANNEL_MISMATCH: "limits belong to another channel",
            MaxReason.NO_LIMIT: "no listed positive limit on the occupied channels",
            MaxReason.NO_ANTENNA_GAIN: "no antenna gain from the controller",
            MaxReason.REFUTED: "radio runs above the reported limits",
        }[self]


@dataclass(frozen=True, slots=True)
class RoamingThreshold:
    """What the site analysis hands the compliance check for one WLAN: the value to set (present only when the status
    is OK) and, otherwise, why none could be derived."""

    status: WlanRoamingStatus
    dbm: int | None
    reasons: tuple[str, ...]
