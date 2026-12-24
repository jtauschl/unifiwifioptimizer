"""The sentence a site's result block says about the exit code: one cell of the verdict by site-state table, the
number always the one the command line passes."""

from collections.abc import Mapping

import pytest

from tests.unit.printed import PLAIN, PLAIN_STEPS
from unifiwifioptimizer.domain.analysis import PartialReason
from unifiwifioptimizer.domain.commands import PrintedCommands
from unifiwifioptimizer.domain.run_status import RunVerdict, SiteStatus
from unifiwifioptimizer.domain.scan import ScanFailureKind, TrustStepContext
from unifiwifioptimizer.report.exit_note import exit_note, host_key_sentence
from unifiwifioptimizer.report.safe_text import MAX_CHARS

UNKNOWN, CHANGED = ScanFailureKind.HOST_KEY_UNKNOWN, ScanFailureKind.HOST_KEY_MISMATCH
BAND_EMPTY, SCAN_FAILED = PartialReason.BAND_EMPTY, PartialReason.SCAN_FAILED

TRUST_B = "`unifiwifioptimizer trust-host-keys --site b`"
UNKNOWN_STEP_B = f"({TRUST_B}, or run again in a terminal)"
CHANGED_STEP_B = f"(find out why the key changed (reset, re-adoption), then {TRUST_B})"

EXIT_CODES = [3, 5, 6, 77]


def status(
    verdict: RunVerdict,
    *,
    site: str = "b",
    causing: tuple[str, ...] = (),
    reasons: tuple[PartialReason, ...] = (),
    no_verifiable_ap: bool = False,
    failures: Mapping[ScanFailureKind, int] | None = None,
) -> SiteStatus:
    return SiteStatus(
        site_id=site,
        verdict=verdict,
        causing_sites=causing,
        partial_reasons=reasons,
        no_verifiable_ap=no_verifiable_ap,
        host_key_failures=failures or {},
    )


OK, PARTIAL, NO_AP = RunVerdict.OK, RunVerdict.PARTIAL, RunVerdict.NO_VERIFIABLE_AP

# (verdict, site state, status, sentence with `{code}` for the exit code), written out from the table of the result
# block: the sentence is never derived from the function under test.
TABLE: list[tuple[RunVerdict, str, SiteStatus, str | None]] = [
    (OK, "complete", status(OK), None),
    (
        PARTIAL,
        "partial, one reason",
        status(PARTIAL, causing=("b",), reasons=(BAND_EMPTY,)),
        "Partial result (band empty), exit {code}.",
    ),
    (
        PARTIAL,
        "partial, two reasons in their order",
        status(PARTIAL, causing=("b",), reasons=(SCAN_FAILED, BAND_EMPTY)),
        "Partial result (scan failed, band empty), exit {code}.",
    ),
    (
        PARTIAL,
        "partial, with host-key failures that left access points verified",
        status(PARTIAL, causing=("b",), reasons=(SCAN_FAILED,), failures={UNKNOWN: 1}),
        "Partial result (scan failed), exit {code}.",
    ),
    (
        PARTIAL,
        "complete, one causing site",
        status(PARTIAL, site="a", causing=("b",)),
        "This site is complete; the run exits {code} (site b).",
    ),
    (
        PARTIAL,
        "complete, two causing sites",
        status(PARTIAL, site="a", causing=("b", "c")),
        "This site is complete; the run exits {code} (sites b, c).",
    ),
    (
        NO_AP,
        "no verifiable access point, host key not stored",
        status(
            NO_AP,
            causing=("b",),
            reasons=(SCAN_FAILED,),
            no_verifiable_ap=True,
            failures={UNKNOWN: 4},
        ),
        f"4 access points with host key not stored {UNKNOWN_STEP_B}; exit {{code}}.",
    ),
    (
        NO_AP,
        "no verifiable access point, one changed host key",
        status(NO_AP, causing=("b",), no_verifiable_ap=True, failures={CHANGED: 1}),
        f"1 access point with changed host key {CHANGED_STEP_B}; exit {{code}}.",
    ),
    (
        NO_AP,
        "no verifiable access point, both host-key failure kinds",
        status(
            NO_AP,
            causing=("b",),
            reasons=(SCAN_FAILED,),
            no_verifiable_ap=True,
            failures={UNKNOWN: 2, CHANGED: 1},
        ),
        f"2 access points with host key not stored {UNKNOWN_STEP_B}, 1 with changed host key {CHANGED_STEP_B}; "
        "exit {code}.",
    ),
    (
        NO_AP,
        "partial, one reason",
        status(NO_AP, site="a", causing=("b",), reasons=(BAND_EMPTY,)),
        "Partial result (band empty); the run exits {code}.",
    ),
    (
        NO_AP,
        "partial, with host-key failures that left access points verified",
        status(NO_AP, site="a", causing=("b",), reasons=(SCAN_FAILED, BAND_EMPTY), failures={CHANGED: 1}),
        "Partial result (scan failed, band empty); the run exits {code}.",
    ),
    (
        NO_AP,
        "complete, one causing site",
        status(NO_AP, site="a", causing=("b",)),
        "This site is complete; the run exits {code} (site b).",
    ),
    (
        NO_AP,
        "complete, several causing sites",
        status(NO_AP, site="a", causing=("b", "c", "d")),
        "This site is complete; the run exits {code} (sites b, c, d).",
    ),
]


@pytest.mark.parametrize("code", EXIT_CODES)
@pytest.mark.parametrize(
    ("verdict", "state", "site_status", "sentence"), TABLE, ids=[f"{cell[0]}-{cell[1]}" for cell in TABLE]
)
def test_every_cell_of_the_verdict_by_site_state_table_says_its_sentence_with_the_exit_code(
    verdict: RunVerdict, state: str, site_status: SiteStatus, sentence: str | None, code: int
) -> None:
    assert site_status.verdict is verdict
    expected = None if sentence is None else sentence.format(code=code)
    assert exit_note(site_status, code, PLAIN_STEPS) == expected


def test_the_table_has_a_cell_for_every_verdict() -> None:
    assert {cell[0] for cell in TABLE} == set(RunVerdict)


REASON_WORDS = {
    PartialReason.AP_UNPARSABLE: "ap unparsable",
    PartialReason.AP_NOT_FOUND: "ap not found",
    PartialReason.SCAN_FAILED: "scan failed",
    PartialReason.BAND_EMPTY: "band empty",
    PartialReason.BAND_FAILED: "band failed",
    PartialReason.INTERFACE_DOWN: "interface down",
    PartialReason.AP_NAME_DUPLICATE: "ap name duplicate",
}


@pytest.mark.parametrize(("reason", "words"), REASON_WORDS.items(), ids=[r.value for r in REASON_WORDS])
def test_a_partial_site_names_each_reason_in_words(reason: PartialReason, words: str) -> None:
    note = exit_note(status(PARTIAL, causing=("b",), reasons=(reason,)), 6, PLAIN_STEPS)
    assert note == f"Partial result ({words}), exit 6."


def test_the_words_table_covers_every_partial_reason() -> None:
    assert set(REASON_WORDS) == set(PartialReason)


@pytest.mark.parametrize("verdict", [PARTIAL, NO_AP])
@pytest.mark.parametrize(
    ("causing", "named"),
    [
        (("b",), "site b"),
        (("b", "c"), "sites b, c"),
        (("b", "c", "d"), "sites b, c, d"),
        (("b", "c", "d", "e"), "sites b, c, d and 1 more"),
        (("b", "c", "d", "e", "f", "g"), "sites b, c, d and 3 more"),
    ],
)
def test_a_complete_site_names_at_most_three_causing_sites_and_counts_the_rest(
    verdict: RunVerdict, causing: tuple[str, ...], named: str
) -> None:
    note = exit_note(status(verdict, site="a", causing=causing), 6, PLAIN_STEPS)
    assert note == f"This site is complete; the run exits 6 ({named})."


def test_the_note_names_the_first_three_in_the_order_given_not_the_sorted_ones() -> None:
    note = exit_note(status(PARTIAL, site="a", causing=("z", "y", "x", "w")), 6, PLAIN_STEPS)
    assert note == "This site is complete; the run exits 6 (sites z, y, x and 1 more)."


def test_a_causing_site_id_is_made_safe_for_the_terminal() -> None:
    hostile = "x\x07y\x1b[31mz"
    note = exit_note(status(PARTIAL, site="a", causing=(hostile,)), 6, PLAIN_STEPS)
    assert note == "This site is complete; the run exits 6 (site x�yz)."


def test_a_causing_site_id_is_bounded_like_every_external_string() -> None:
    long_id = "q" * (MAX_CHARS + 20)
    note = exit_note(status(PARTIAL, site="a", causing=(long_id,)), 6, PLAIN_STEPS)
    assert note == f"This site is complete; the run exits 6 (site {'q' * (MAX_CHARS - 1)}…)."


# --- host_key_sentence ------------------------------------------------------------------------------------------

GATE_RAN = TrustStepContext(gate_ran=True, commands=PLAIN)
TRUST_OFFICE = "`unifiwifioptimizer trust-host-keys --site office`"
GATE_LINES = "the host-key lines above say why a key was refused and what to do; a declined key is asked again on the"


@pytest.mark.parametrize(
    ("failures", "sentence"),
    [
        (
            {UNKNOWN: 1},
            f"1 access point with host key not stored ({TRUST_OFFICE}, or run again in a terminal)",
        ),
        (
            {UNKNOWN: 3},
            f"3 access points with host key not stored ({TRUST_OFFICE}, or run again in a terminal)",
        ),
        (
            {CHANGED: 1},
            "1 access point with changed host key "
            f"(find out why the key changed (reset, re-adoption), then {TRUST_OFFICE})",
        ),
        (
            {CHANGED: 2},
            "2 access points with changed host key "
            f"(find out why the key changed (reset, re-adoption), then {TRUST_OFFICE})",
        ),
        (
            {UNKNOWN: 2, CHANGED: 1},
            f"2 access points with host key not stored ({TRUST_OFFICE}, or run again in a terminal), "
            "1 with changed host key "
            f"(find out why the key changed (reset, re-adoption), then {TRUST_OFFICE})",
        ),
        (
            {CHANGED: 1, UNKNOWN: 1},
            f"1 access point with host key not stored ({TRUST_OFFICE}, or run again in a terminal), "
            "1 with changed host key "
            f"(find out why the key changed (reset, re-adoption), then {TRUST_OFFICE})",
        ),
        (
            {UNKNOWN: 0, CHANGED: 2},
            "2 access points with changed host key "
            f"(find out why the key changed (reset, re-adoption), then {TRUST_OFFICE})",
        ),
        (
            {UNKNOWN: 2, CHANGED: 0},
            f"2 access points with host key not stored ({TRUST_OFFICE}, or run again in a terminal)",
        ),
    ],
)
def test_the_host_key_sentence_counts_each_failure_kind_in_declaration_order_with_its_step(
    failures: dict[ScanFailureKind, int], sentence: str
) -> None:
    assert host_key_sentence("office", failures, PLAIN_STEPS) == sentence


@pytest.mark.parametrize(
    ("failures", "sentence"),
    [
        (
            {UNKNOWN: 2},
            f"2 access points with host key not stored ({GATE_LINES} next run in a terminal, or stored with "
            f"{TRUST_OFFICE})",
        ),
        (
            {CHANGED: 1},
            f"1 access point with changed host key (find out why the key changed (reset, re-adoption); {GATE_LINES} "
            f"next run in a terminal, or replaced with {TRUST_OFFICE})",
        ),
    ],
)
def test_after_the_gate_ran_the_sentence_points_to_the_gate_lines(
    failures: dict[ScanFailureKind, int], sentence: str
) -> None:
    assert host_key_sentence("office", failures, GATE_RAN) == sentence


def test_the_step_prints_the_options_of_the_run() -> None:
    commands = PrintedCommands(
        config_option=" --config-file=/etc/uwo.yaml", store_option=" --known-hosts=/k", withheld=()
    )
    sentence = host_key_sentence("office", {UNKNOWN: 1}, TrustStepContext(gate_ran=False, commands=commands))
    assert sentence == (
        "1 access point with host key not stored "
        "(`unifiwifioptimizer --config-file=/etc/uwo.yaml trust-host-keys --site office --known-hosts=/k`, "
        "or run again in a terminal)"
    )


def test_the_host_key_sentence_of_a_site_names_its_own_id_not_the_first_causing_site() -> None:
    site_status = status(NO_AP, site="d", causing=("b", "d"), no_verifiable_ap=True, failures={UNKNOWN: 1})
    assert exit_note(site_status, 5, PLAIN_STEPS) == (
        "1 access point with host key not stored "
        "(`unifiwifioptimizer trust-host-keys --site d`, or run again in a terminal); exit 5."
    )


def test_the_exit_note_of_a_site_without_verifiable_access_point_follows_the_gate_in_its_step() -> None:
    site_status = status(NO_AP, site="office", causing=("office",), no_verifiable_ap=True, failures={UNKNOWN: 2})
    assert exit_note(site_status, 5, GATE_RAN) == (
        f"2 access points with host key not stored ({GATE_LINES} next run in a terminal, or stored with "
        f"{TRUST_OFFICE}); exit 5."
    )
