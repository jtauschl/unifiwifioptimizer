"""What one site analysis needs, assembled by the application layer from the configuration, the snapshot and
the scans; the core never sees the configuration types themselves."""

from collections.abc import Mapping
from dataclasses import dataclass

from unifiwifioptimizer.domain.models import SiteSnapshot
from unifiwifioptimizer.domain.profile import ProfileSet
from unifiwifioptimizer.domain.scan import ScanInput
from unifiwifioptimizer.rf.corridor import PathLossModel
from unifiwifioptimizer.rf.settings import RfSettings


@dataclass(frozen=True, slots=True, kw_only=True)
class SiteAnalysisInput:
    """`scan` is what the site's scan produced, or says why there is none (skipped by the run, or no neighbor
    pair configured). `neighbors` is the operator's adjacency as configured (one direction is enough; the
    analysis symmetrizes it)."""

    snapshot: SiteSnapshot
    scan: ScanInput
    neighbors: Mapping[str, frozenset[str]]
    environment: PathLossModel
    rf: RfSettings
    scan_passes: int
    tool_version: str
    wlan_profiles: Mapping[str, str]
    profiles: ProfileSet
    extended: bool = False
