"""Progress as a port: the application reports what it is doing, the command line decides how to show it.

Events are emitted from the coordinating thread only — with a pool (`scan_concurrency` > 1) the
orchestrator reports as it consumes the results, never from a worker — so an implementation needs no
locking.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from unifiwifioptimizer.domain.scan import ScanFailure, ScanPass


class Phase(StrEnum):
    """A step that can take long before anything else is said. The command line words it."""

    CONFIG = "config"
    ENVIRONMENT = "environment"
    READING_SITE = "reading_site"
    HOST_KEYS = "host_keys"
    KEYSCAN = "keyscan"


@dataclass(frozen=True, slots=True)
class ScanPosition:
    """Where one scan stands in its site's run; both indexes start at 0."""

    ap_index: int
    ap_total: int
    pass_index: int
    passes: int


class PhaseProgress(Protocol):
    def phase_started(self, phase: Phase, subject: str | None) -> None: ...


class ScanProgress(Protocol):
    def scan_started(self, ap_name: str, position: ScanPosition) -> None: ...

    def scan_finished(self, ap_name: str, outcome: ScanPass | ScanFailure) -> None: ...


class Progress(PhaseProgress, ScanProgress, Protocol):
    def site_started(self, site_id: str, scanning: bool) -> None: ...

    def analysis_started(self, site_id: str) -> None: ...
