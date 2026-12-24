"""The exit codes a person can read before a run: the help screens, the README table and the stderr line say what the
process returns, from one table."""

import re
import unicodedata
from pathlib import Path

import pytest

from tests.unit.printed import PLAIN
from unifiwifioptimizer.app.run import RunResult, SiteOutcome
from unifiwifioptimizer.cli import main as cli
from unifiwifioptimizer.cli.exit_codes import (
    EXIT_CODES,
    SUBCOMMAND_EXITS,
    SUBCOMMAND_HELP_OVERRIDES,
    ExitCode,
    epilog,
)
from unifiwifioptimizer.domain.analysis import PartialReason
from unifiwifioptimizer.domain.scan import ScanFailureKind

README = Path(__file__).resolve().parents[2] / "README.md"
TABLE = re.compile(r"<!-- exit-codes:start -->\n(?P<table>.*?)\n<!-- exit-codes:end -->", re.DOTALL)
ROW = re.compile(r"^\| (?P<code>\d+) \| (?P<meaning>[^|]+?) \|", re.MULTILINE)
HELP_LINE_CELLS = 80


def cells(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(char) in "WF" else 1 for char in text)


def partial(site: str, *reasons: PartialReason) -> SiteOutcome:
    return SiteOutcome(
        site_id=site,
        scanning=True,
        partial_reasons=reasons,
        scanned_ap_count=4,
        verifiable_ap_count=4,
        host_key_failures={},
    )


def no_verifiable(site: str) -> SiteOutcome:
    return SiteOutcome(
        site_id=site,
        scanning=True,
        partial_reasons=(PartialReason.SCAN_FAILED,),
        scanned_ap_count=4,
        verifiable_ap_count=0,
        host_key_failures={ScanFailureKind.HOST_KEY_UNKNOWN: 4},
    )


def lines(*outcomes: SiteOutcome) -> list[str]:
    result = RunResult(reports=(), outcomes=outcomes, host_key_gate_ran=False)
    return cli.exit_lines(result, PLAIN, cli.exit_code_for_run(result))


def test_every_exit_code_has_a_row_in_the_table() -> None:
    assert set(EXIT_CODES) == set(ExitCode)


def test_every_subcommand_list_names_codes_of_the_enum_once() -> None:
    for subcommand, codes in SUBCOMMAND_EXITS.items():
        assert subcommand in cli.SUBCOMMAND_HELP
        assert len(set(codes)) == len(codes)
        assert ExitCode.OK in codes and ExitCode.USAGE in codes


def test_every_override_names_a_code_its_subcommand_returns() -> None:
    for subcommand, code in SUBCOMMAND_HELP_OVERRIDES:
        assert code in SUBCOMMAND_EXITS[subcommand]


def test_the_top_level_help_lists_every_code_with_its_sentence(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = capsys.readouterr().out
    for code, doc in EXIT_CODES.items():
        assert re.search(rf"^  {int(code)} +{re.escape(doc.help)}$", out, re.MULTILINE), code


@pytest.mark.parametrize("subcommand", sorted(SUBCOMMAND_EXITS))
def test_a_subcommand_help_lists_its_own_codes_and_no_other(
    subcommand: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit):
        cli.main([subcommand, "--help"])
    out = capsys.readouterr().out
    listed = {int(number) for number in re.findall(r"^  (\d+) {1,3}\S", out.split("exit codes:")[1], re.MULTILINE)}
    assert listed == {int(code) for code in SUBCOMMAND_EXITS[subcommand]}


def test_trust_host_keys_means_another_thing_by_5_than_run() -> None:
    run, trust = epilog("run"), epilog("trust-host-keys")
    assert "no access point could be verified" in run
    assert "an access point could not be handled" in trust
    assert "could be verified" not in trust
    assert not re.search(r"^  6 ", trust, re.MULTILINE)


def test_trust_host_keys_advertises_the_exit_7_its_missing_keyscan_returns() -> None:
    """`test_trust_host_keys_exits_7_when_ssh_keyscan_is_missing` runs the path; this keeps the help in step with it."""
    assert ExitCode.ENVIRONMENT in SUBCOMMAND_EXITS["trust-host-keys"]
    assert re.search(r"^  7 +ssh-keyscan not found$", epilog("trust-host-keys"), re.MULTILINE)
    assert re.search(
        r"^  7 +ssh, ssh-keyscan or askpass helper missing, or ssh not 8.4 or newer$", epilog("run"), re.MULTILINE
    )


def test_every_printed_epilog_line_fits_80_cells() -> None:
    for subcommand in (None, *SUBCOMMAND_EXITS):
        for line in epilog(subcommand).splitlines():
            assert cells(line) <= HELP_LINE_CELLS, line


def test_the_readme_table_names_the_codes_and_meanings_of_the_enum() -> None:
    match = TABLE.search(README.read_text(encoding="utf-8"))
    assert match is not None, "the README exit-code table lost its markers"
    documented = [(int(row["code"]), row["meaning"]) for row in ROW.finditer(match.group("table"))]
    assert documented == [(int(code), doc.meaning) for code, doc in EXIT_CODES.items()]


def test_a_partial_run_prints_one_line_per_partial_site_with_its_reasons() -> None:
    assert lines(
        partial("a", PartialReason.BAND_EMPTY, PartialReason.AP_NOT_FOUND),
        partial("b"),
        partial("c", PartialReason.INTERFACE_DOWN),
    ) == [
        "unifiwifioptimizer: exit 6: site a: partial result (band empty, ap not found)",
        "unifiwifioptimizer: exit 6: site c: partial result (interface down)",
    ]


def test_a_run_that_exits_5_prints_no_exit_6_line_for_a_site_that_is_only_partial() -> None:
    result = lines(partial("a", PartialReason.BAND_EMPTY), no_verifiable("b"))
    assert len(result) == 1
    assert "exit 5: site b:" in result[0]
    assert "exit 6" not in result[0]


def test_a_clean_run_prints_no_exit_line() -> None:
    assert lines(partial("a")) == []


def test_a_site_id_with_an_escape_sequence_cannot_reach_the_terminal_through_the_exit_6_line() -> None:
    (line,) = lines(partial("x\x1b[2Jy", PartialReason.BAND_EMPTY))
    assert "\x1b" not in line


def test_config_without_a_site_prints_the_usage_of_config(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["config"])
    assert exc_info.value.code == ExitCode.USAGE
    assert "usage: unifiwifioptimizer config" in capsys.readouterr().err
