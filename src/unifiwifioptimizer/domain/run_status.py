"""What a run came to and what one site contributes to it, as the report states it. The exit code itself is the command
line's (`cli/exit_codes.py`); the domain only says which case a site is in, so the report and the exit line cannot
disagree about it."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from unifiwifioptimizer.domain.analysis import PartialReason
from unifiwifioptimizer.domain.scan import ScanFailureKind


class RunVerdict(StrEnum):
    """What the run as a whole came to; the command line turns it into the exit code."""

    OK = "ok"
    PARTIAL = "partial"
    NO_VERIFIABLE_AP = "no_verifiable_ap"


@dataclass(frozen=True, slots=True, kw_only=True)
class SiteStatus:
    """One site's part in the run's verdict. `causing_sites` are the ids of the sites that make the verdict what it is
    (none for `OK`); `partial_reasons` and `no_verifiable_ap` are this site's own state, and `host_key_failures` the
    access points of this site per host-key failure kind."""

    site_id: str
    verdict: RunVerdict
    causing_sites: tuple[str, ...]
    partial_reasons: tuple[PartialReason, ...]
    no_verifiable_ap: bool
    host_key_failures: Mapping[ScanFailureKind, int]
