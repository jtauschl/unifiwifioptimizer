"""The words that say why a run exits as it does: the host-key sentence of exit 5 and the note a site's result block
carries. Built from domain values only; the number is the command line's and arrives as an argument."""

from collections.abc import Mapping

from unifiwifioptimizer.domain.run_status import RunVerdict, SiteStatus
from unifiwifioptimizer.domain.scan import FAILURE_ADVICE, ScanFailureKind, TrustStepContext, failure_step
from unifiwifioptimizer.report.safe_text import safe_text

NAMED_SITES = 3


def host_key_sentence(site_id: str, failures: Mapping[ScanFailureKind, int], context: TrustStepContext) -> str:
    """The access points of a site that kept every one of them unverified, per failure kind, each with its next step."""
    parts: list[str] = []
    for kind in ScanFailureKind:
        count = failures.get(kind)
        if not count:
            continue
        step = failure_step(kind, site_id, context)
        noun = "access point" if count == 1 else "access points"
        lead = f"{count} {noun} with" if not parts else f"{count} with"
        parts.append(f"{lead} {FAILURE_ADVICE[kind].words} ({step})")
    return ", ".join(parts)


def _sites(site_ids: tuple[str, ...]) -> str:
    named = ", ".join(safe_text(site_id) for site_id in site_ids[:NAMED_SITES])
    rest = len(site_ids) - NAMED_SITES
    label = "site" if len(site_ids) == 1 else "sites"
    return f"{label} {named}" + (f" and {rest} more" if rest > 0 else "")


def exit_note(status: SiteStatus, exit_code: int, context: TrustStepContext) -> str | None:
    """The sentence of the result block about the exit code; none when the run exits 0."""
    if status.verdict is RunVerdict.OK:
        return None
    reasons = ", ".join(reason.words for reason in status.partial_reasons)
    if status.verdict is RunVerdict.NO_VERIFIABLE_AP:
        if status.no_verifiable_ap:
            return f"{host_key_sentence(status.site_id, status.host_key_failures, context)}; exit {exit_code}."
        if status.partial_reasons:
            return f"Partial result ({reasons}); the run exits {exit_code}."
    elif status.partial_reasons:
        return f"Partial result ({reasons}), exit {exit_code}."
    return f"This site is complete; the run exits {exit_code} ({_sites(status.causing_sites)})."
