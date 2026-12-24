"""The values that say what a run came to: the verdict enum, the site status, and the statuses a run result derives from
its outcomes."""

from dataclasses import FrozenInstanceError, fields, replace
from enum import StrEnum

import pytest

from tests.unit.analysis.builders import golden_input
from tests.unit.app.test_run import host_key_unknown, outcome
from unifiwifioptimizer.analysis.site_analyzer import analyze_site
from unifiwifioptimizer.app.run import RunResult, SiteOutcome
from unifiwifioptimizer.domain.analysis import PartialReason
from unifiwifioptimizer.domain.report import SiteReport
from unifiwifioptimizer.domain.run_status import RunVerdict, SiteStatus
from unifiwifioptimizer.domain.scan import ScanFailureKind

UNKNOWN, CHANGED = ScanFailureKind.HOST_KEY_UNKNOWN, ScanFailureKind.HOST_KEY_MISMATCH
BAND_EMPTY, SCAN_FAILED, AP_NOT_FOUND = PartialReason.BAND_EMPTY, PartialReason.SCAN_FAILED, PartialReason.AP_NOT_FOUND


def a_status(**overrides: object) -> SiteStatus:
    values: dict[str, object] = {
        "site_id": "default",
        "verdict": RunVerdict.PARTIAL,
        "causing_sites": ("default",),
        "partial_reasons": (BAND_EMPTY,),
        "no_verifiable_ap": False,
        "host_key_failures": {UNKNOWN: 1},
    }
    values.update(overrides)
    return SiteStatus(**values)  # type: ignore[arg-type]


def test_the_verdict_is_a_string_enum_with_its_three_members_and_their_words() -> None:
    assert issubclass(RunVerdict, StrEnum)
    assert {member.name: member.value for member in RunVerdict} == {
        "OK": "ok",
        "PARTIAL": "partial",
        "NO_VERIFIABLE_AP": "no_verifiable_ap",
    }


@pytest.mark.parametrize(
    ("word", "member"),
    [("ok", RunVerdict.OK), ("partial", RunVerdict.PARTIAL), ("no_verifiable_ap", RunVerdict.NO_VERIFIABLE_AP)],
)
def test_a_verdict_is_looked_up_by_its_word_and_is_equal_to_it(word: str, member: RunVerdict) -> None:
    assert RunVerdict(word) is member
    assert member == word
    assert str(member) == word


def test_a_site_status_has_exactly_the_documented_fields() -> None:
    assert {field.name for field in fields(SiteStatus)} == {
        "site_id",
        "verdict",
        "causing_sites",
        "partial_reasons",
        "no_verifiable_ap",
        "host_key_failures",
    }


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("site_id", "other"),
        ("verdict", RunVerdict.OK),
        ("causing_sites", ()),
        ("partial_reasons", ()),
        ("no_verifiable_ap", True),
        ("host_key_failures", {}),
    ],
)
def test_a_site_status_is_frozen_and_keeps_its_value_after_the_refused_assignment(name: str, value: object) -> None:
    status = a_status()
    before = getattr(status, name)
    with pytest.raises(FrozenInstanceError):
        setattr(status, name, value)
    assert getattr(status, name) == before


def test_a_site_status_is_a_value_two_equal_ones_are_equal_and_a_different_field_differs() -> None:
    assert a_status() == a_status()
    assert a_status() != a_status(verdict=RunVerdict.NO_VERIFIABLE_AP)
    assert a_status() != a_status(host_key_failures={CHANGED: 1})


def test_a_site_status_takes_its_fields_by_keyword_only() -> None:
    with pytest.raises(TypeError):
        SiteStatus("default", RunVerdict.OK, (), (), False, {})  # type: ignore[call-arg]


# --- RunResult.statuses -----------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def base_report() -> SiteReport:
    return analyze_site(golden_input())


def result_of(base: SiteReport, *outcomes: SiteOutcome) -> RunResult:
    reports = tuple(replace(base, site_id=o.site_id) for o in outcomes)
    return RunResult(reports=reports, outcomes=outcomes, host_key_gate_ran=False)


def status_of(
    site: str,
    verdict: RunVerdict,
    causing: tuple[str, ...],
    *,
    reasons: tuple[PartialReason, ...] = (),
    no_verifiable_ap: bool = False,
    failures: dict[ScanFailureKind, int] | None = None,
) -> SiteStatus:
    return SiteStatus(
        site_id=site,
        verdict=verdict,
        causing_sites=causing,
        partial_reasons=reasons,
        no_verifiable_ap=no_verifiable_ap,
        host_key_failures=failures or {},
    )


def test_a_run_without_a_cause_gives_every_site_the_ok_verdict_and_no_causing_site(base_report: SiteReport) -> None:
    result = result_of(base_report, outcome(site_id="a"), outcome(site_id="b"), outcome(site_id="c", scanning=False))
    assert result.statuses == (
        status_of("a", RunVerdict.OK, ()),
        status_of("b", RunVerdict.OK, ()),
        status_of("c", RunVerdict.OK, ()),
    )


def test_a_partial_run_names_the_partial_sites_in_the_order_of_the_run_on_every_status(base_report: SiteReport) -> None:
    result = result_of(
        base_report,
        outcome(site_id="a"),
        outcome(site_id="c", partial_reasons=(SCAN_FAILED, AP_NOT_FOUND)),
        outcome(site_id="b", partial_reasons=(BAND_EMPTY,)),
    )
    causing = ("c", "b")
    assert result.statuses == (
        status_of("a", RunVerdict.PARTIAL, causing),
        status_of("c", RunVerdict.PARTIAL, causing, reasons=(SCAN_FAILED, AP_NOT_FOUND)),
        status_of("b", RunVerdict.PARTIAL, causing, reasons=(BAND_EMPTY,)),
    )


def test_a_partial_run_keeps_the_host_key_failures_of_a_site_that_still_has_verified_access_points(
    base_report: SiteReport,
) -> None:
    partial = outcome(
        site_id="a", partial_reasons=(SCAN_FAILED,), verifiable_ap_count=2, host_key_failures={CHANGED: 2}
    )
    result = result_of(base_report, partial)
    assert result.statuses == (
        status_of("a", RunVerdict.PARTIAL, ("a",), reasons=(SCAN_FAILED,), failures={CHANGED: 2}),
    )


def test_a_run_with_no_verifiable_access_point_names_only_the_sites_that_have_none(base_report: SiteReport) -> None:
    result = result_of(
        base_report,
        outcome(site_id="a", partial_reasons=(BAND_EMPTY,)),
        outcome(
            site_id="b",
            verifiable_ap_count=0,
            host_key_failures=host_key_unknown(2),
            partial_reasons=(SCAN_FAILED,),
        ),
        outcome(site_id="c"),
        outcome(site_id="d", verifiable_ap_count=0, host_key_failures={CHANGED: 1}),
    )
    causing = ("b", "d")
    assert result.statuses == (
        status_of("a", RunVerdict.NO_VERIFIABLE_AP, causing, reasons=(BAND_EMPTY,)),
        status_of(
            "b",
            RunVerdict.NO_VERIFIABLE_AP,
            causing,
            reasons=(SCAN_FAILED,),
            no_verifiable_ap=True,
            failures={UNKNOWN: 2},
        ),
        status_of("c", RunVerdict.NO_VERIFIABLE_AP, causing),
        status_of("d", RunVerdict.NO_VERIFIABLE_AP, causing, no_verifiable_ap=True, failures={CHANGED: 1}),
    )


def test_the_statuses_have_one_site_per_report_in_the_order_of_the_reports(base_report: SiteReport) -> None:
    result = result_of(
        base_report, outcome(site_id="z"), outcome(site_id="m", partial_reasons=(BAND_EMPTY,)), outcome(site_id="a")
    )
    assert [report.site_id for report in result.reports] == ["z", "m", "a"]
    assert [status.site_id for status in result.statuses] == [report.site_id for report in result.reports]


def test_the_verdict_of_every_status_is_the_verdict_of_the_run(base_report: SiteReport) -> None:
    result = result_of(base_report, outcome(site_id="a"), outcome(site_id="b", partial_reasons=(BAND_EMPTY,)))
    assert {status.verdict for status in result.statuses} == {result.verdict} == {RunVerdict.PARTIAL}
