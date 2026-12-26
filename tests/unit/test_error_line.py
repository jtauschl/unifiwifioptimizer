"""The line printed for an error that ended the run: a long path never displaces the diagnosis behind it."""

import argparse
import errno
import inspect
import os
from collections.abc import Callable
from pathlib import Path, PurePath
from types import SimpleNamespace
from typing import Any

import pytest

from tests.unit.app.test_trust_decision import NO_EXPECTATION, cand, held
from tests.unit.printed import given
from tests.unit.test_cli_commands import FixtureApi, loaded
from unifiwifioptimizer.adapters.unifi.client import UnifiClient
from unifiwifioptimizer.adapters.unifi.dump import DumpWriter
from unifiwifioptimizer.adapters.unifi.tls import TlsPolicy
from unifiwifioptimizer.adapters.unifi.validate import MAX_DEPTH, walk_depth
from unifiwifioptimizer.app.run import select_sites
from unifiwifioptimizer.app.trust import Refused, TrustOutcome, TrustResult, plan_trust
from unifiwifioptimizer.app.use_cases import resolve_site
from unifiwifioptimizer.cli import main as cli
from unifiwifioptimizer.cli.error_line import error_line
from unifiwifioptimizer.cli.exit_codes import ExitCode
from unifiwifioptimizer.config.load import LoadedConfig, load_config
from unifiwifioptimizer.config.locations import ConfigLocation
from unifiwifioptimizer.config.schema import Config
from unifiwifioptimizer.domain import errors
from unifiwifioptimizer.domain.commands import PROGRAM
from unifiwifioptimizer.domain.errors import (
    MAX_ERROR_CHARS,
    MAX_PATH_CHARS,
    ConfigError,
    ConfigNotFoundError,
    ConfigTimeoutError,
    ControllerError,
    LocatedError,
    SchemaError,
    UwoError,
)
from unifiwifioptimizer.domain.models import ParsedList, Site
from unifiwifioptimizer.report.safe_text import NAME_MAX, bounded_path, bounded_repr

PREFIX = f"{PROGRAM}: error: "


def nested_document(levels: int, key_length: int) -> dict[str, object]:
    """`levels` mappings inside each other, each under a plain key of `key_length` characters."""
    document: dict[str, object] = {}
    node = document
    for level in range(levels):
        child: dict[str, object] = {}
        node[chr(ord("a") + level % 26) * key_length] = child
        node = child
    return document


def printed_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], argv: list[str], api: object | None = None
) -> tuple[int, str]:
    """`main` with the controller faked by `api`; the single stderr line, without its newline."""
    if api is not None:
        monkeypatch.setattr(cli, "load_config", lambda explicit=None, commands=None: loaded())
        monkeypatch.setattr(cli, "_client", lambda loaded_config, args, commands: (api, None))
    code = cli.main(argv)
    err = capsys.readouterr().err
    assert err.endswith("\n") and err.count("\n") == 1
    return code, err.removesuffix("\n")


def path_part(line: str, detail: str) -> str:
    assert line.startswith(PREFIX) and line.endswith(f": {detail}")
    return line.removeprefix(PREFIX).removesuffix(f": {detail}")


class DeepControllerApi:
    """The response of a controller that nests deeper than the limit, under 64-character keys: the worst path."""

    def sites(self) -> None:
        walk_depth(nested_document(MAX_DEPTH + 1, 64))


class RefusedSiteIdApi:
    """The real client refusing a site id of 3000 characters before it sends anything."""

    def sites(self) -> None:
        client = UnifiClient(loaded().config.controller, TlsPolicy.from_options(None, None), given())
        client.devices("s" * 3000)


@pytest.mark.parametrize(
    ("api", "detail", "tail"),
    [
        (DeepControllerApi(), f"nesting deeper than {MAX_DEPTH}", chr(ord("a") + MAX_DEPTH % 26) * 64),
        (RefusedSiteIdApi(), "not a site id", "s" * 64),
    ],
    ids=["schema", "controller"],
)
def test_a_long_controller_path_is_cut_in_the_middle_and_its_diagnosis_stays_whole(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], api: object, detail: str, tail: str
) -> None:
    code, line = printed_error(monkeypatch, capsys, ["sites"], api)
    shown = path_part(line, detail)
    assert code == ExitCode.UNEXPECTED_ERROR
    assert len(shown) == MAX_PATH_CHARS and "…" in shown
    assert shown.startswith(("$.", "s")) and shown.endswith(tail)


@pytest.mark.parametrize(
    ("length", "code", "detail_start", "tail"),
    [
        (2436, errno.ENAMETOOLONG, f": cannot open directory ({os.strerror(errno.ENAMETOOLONG)})", "d" * NAME_MAX),
        (2436, errno.ENOENT, ": not found; ", "/config.yaml"),
        (627, errno.ENOENT, ": not found; ", "/config.yaml"),
    ],
    ids=["too long to open", "long and missing", "short and missing"],
)
def test_a_long_config_file_path_keeps_the_end_that_names_the_file(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    length: int,
    code: int,
    detail_start: str,
    tail: str,
) -> None:
    """Which error a file system gives for a path that long differs (macOS has a path limit of 1024, Linux of 4096),
    so the failure of the directory open is injected and the loader, `main` and the printed line are real."""
    real_open = os.open

    def open_failing_for_a_directory(path: object, flags: int, *args: Any, **kwargs: Any) -> int:
        if flags & os.O_DIRECTORY:
            raise OSError(code, os.strerror(code))
        return real_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", open_failing_for_a_directory)
    named = "/nonexistent/" + "d" * (length - len("/nonexistent//config.yaml")) + "/config.yaml"
    assert len(named) == length
    exit_code, line = printed_error(monkeypatch, capsys, ["--config-file", named, "sites"])
    shown = line.removeprefix(PREFIX).partition(detail_start)[0]
    assert exit_code == ExitCode.CONFIG and detail_start in line
    assert len(shown) == MAX_PATH_CHARS and shown.startswith("/nonexistent/") and shown.endswith(tail)


def test_a_path_up_to_the_bound_is_printed_whole_and_unmarked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    named = "/nonexistent/" + "d" * (MAX_PATH_CHARS - len("/nonexistent//config.yaml")) + "/config.yaml"
    assert len(named) == MAX_PATH_CHARS
    _, line = printed_error(monkeypatch, capsys, ["--config-file", named, "sites"])
    assert line.startswith(f"{PREFIX}{named}: not found; ")


def test_the_missing_configuration_error_keeps_its_command_whole_whatever_the_path() -> None:
    for length in (MAX_PATH_CHARS, 1900, 4000):
        named = Path("/uwo-absent/\x1b[31m\x07" + "d" * length)
        commands = given(config_file=str(named))
        with pytest.raises(ConfigNotFoundError) as raised:
            load_config(named, commands)
        line = error_line(raised.value)
        assert line.endswith(f": not found; {commands.init()} creates it")
        assert len(line) <= len(PREFIX) + MAX_PATH_CHARS + len(": ") + MAX_ERROR_CHARS
        assert "\x1b" not in line and "\x07" not in line and "�" in line


def test_a_detail_of_the_tool_is_bounded_at_its_own_length_and_the_path_keeps_its_share() -> None:
    line = error_line(ConfigError("p" * 5000, "d" * 5000))
    shown, _, detail = line.removeprefix(PREFIX).partition(": d")
    assert len(shown) == MAX_PATH_CHARS and len("d" + detail) == MAX_ERROR_CHARS


@pytest.mark.parametrize("error_class", [ConfigError, SchemaError, ControllerError])
def test_a_control_character_in_a_path_or_a_detail_never_reaches_the_terminal(error_class: type[LocatedError]) -> None:
    line = error_line(error_class("a\x1b[31mb\nc", "d\x07e"))
    assert line == f"{PREFIX}ab�c: d�e"


def test_an_error_without_a_location_prints_its_sentence_under_one_bound() -> None:
    line = error_line(errors.ToolEnvironmentError("x" * 5000))
    assert line == PREFIX + "x" * (MAX_ERROR_CHARS - 1) + "…"


def test_every_error_that_takes_a_path_derives_from_the_located_error() -> None:
    """A class that took a `path` and did not derive from `LocatedError` would print under the one bound again."""
    takes_a_path = {
        cls
        for _, cls in inspect.getmembers(errors, inspect.isclass)
        if issubclass(cls, UwoError)
        and cls.__module__ == errors.__name__
        and "path" in inspect.signature(cls.__init__).parameters
    }
    assert takes_a_path == {cls for cls in takes_a_path if issubclass(cls, LocatedError)}
    assert {SchemaError, ConfigError, ConfigNotFoundError, ConfigTimeoutError, ControllerError} <= takes_a_path


def test_a_path_at_the_bound_is_whole_and_one_character_over_it_keeps_the_first_44_and_the_last_255() -> None:
    assert bounded_path("a" * MAX_PATH_CHARS) == "a" * MAX_PATH_CHARS
    over = "h" * 44 + "mm" + "t" * NAME_MAX
    assert len(over) == MAX_PATH_CHARS + 1
    assert bounded_path(over) == "h" * 44 + "…" + "t" * NAME_MAX


def test_the_bound_applies_to_the_sanitized_text() -> None:
    """Removing an escape sequence brings this path to the bound, so it is whole; a cut before the removal would
    mark it."""
    path = "x" * 100 + "\x1b[31m" + "y" * 200
    assert len(path) > MAX_PATH_CHARS and bounded_path(path) == "x" * 100 + "y" * 200


def test_a_last_segment_of_name_max_characters_is_never_cut() -> None:
    last = "n" * NAME_MAX
    shown = bounded_path("/" + "d" * 2000 + "/" + last)
    assert shown.endswith(last) and len(shown) == MAX_PATH_CHARS


def test_a_cut_path_is_sanitized_before_it_is_cut() -> None:
    shown = bounded_path("\x1b[31m" + "d" * 400 + "\nname")
    assert "\x1b" not in shown and "\n" not in shown and shown.endswith("�name")


def test_a_trust_line_keeps_the_reason_whole_beside_a_name_at_its_own_bound() -> None:
    result = TrustResult(
        ap_name="n" * 128, outcome=TrustOutcome.FAILED, basis=None, detail="why " * 20, next_step="run `x` again"
    )
    line = cli._result_line(result)
    assert line.startswith("n" * 63 + "…: ") and line.endswith("; run `x` again") and "why " * 20 in line


def test_the_legacy_location_line_shows_both_paths_bounded(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    legacy_dir = "/legacy/" + "d" * 2000
    target_dir = "/target/" + "t" * 2000
    monkeypatch.setattr(cli, "default_config_path", lambda: Path(target_dir) / "config.yaml")
    cli._warn_legacy_location(ConfigLocation(Path(legacy_dir) / "config.yaml", legacy=True))
    err = capsys.readouterr().err
    legacy_shown = bounded_path(f"{legacy_dir}/config.yaml")
    target_shown = bounded_path(f"{target_dir}/config.yaml")
    assert f"configuration at {legacy_shown}; move it to {target_shown} and keep it private" in err
    assert legacy_dir not in err and target_dir not in err


def test_the_profiles_header_and_the_init_line_show_a_long_path_bounded(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    long_path = Path("/over/" + "d" * 2000 + "/profiles.yaml")
    monkeypatch.setattr(
        cli, "load_profiles", lambda override, location: SimpleNamespace(override_path=long_path, override_text="")
    )
    cli._print_profiles(long_path, ConfigLocation(Path("/cfg/config.yaml"), legacy=False))
    (header,) = [line for line in capsys.readouterr().out.splitlines() if line.startswith("# --- overrides from")]
    assert header == f"# --- overrides from {bounded_path(str(long_path))} ---"

    monkeypatch.setattr(cli, "run_init", lambda path, **_: long_path)
    cli._init(argparse.Namespace(config_file=None, known_hosts=None))
    err = capsys.readouterr().err.splitlines()[-1]
    assert err.startswith(f"{PROGRAM}: wrote {bounded_path(str(long_path))} (mode 0600); ")


def test_an_unquotable_state_directory_is_named_by_its_start_and_its_end() -> None:
    state = "/over/" + "d" * 2000 + '/q"x'
    with pytest.raises(ConfigError) as raised:
        cli._known_hosts_path(argparse.Namespace(known_hosts=None), {"XDG_STATE_HOME": state})
    shown = raised.value.detail.partition(": ")[2].partition("; set XDG_STATE_HOME")[0]
    assert shown.startswith("/over/ddd") and shown.endswith('/q"x/unifiwifioptimizer/known_hosts')
    assert len(shown) == MAX_PATH_CHARS


def test_a_store_path_that_names_no_file_keeps_its_diagnosis(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, line = printed_error(monkeypatch, capsys, ["run", "--known-hosts", "/" + "x" * 3000 + "/.."])
    assert code == ExitCode.CONFIG
    assert line.endswith("/.. names no file; give the path of the store file") and "known_hosts: /xxx" in line
    assert len(line) < len(PREFIX) + MAX_PATH_CHARS + 100


def test_a_dump_directory_that_cannot_be_opened_is_named_by_its_start_and_its_end(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("")
    directory = blocker / ("d" * 2000)
    with pytest.raises(ConfigError) as raised:
        DumpWriter(directory).write("x", {})
    assert raised.value.detail.startswith(f"cannot open directory {str(blocker)[:20]}")
    assert raised.value.detail.partition("directory ")[2].partition(" (")[0].endswith("d" * NAME_MAX)
    assert len(error_line(raised.value)) < len(PREFIX) + len("--dump-api: ") + MAX_PATH_CHARS + 100


def configured_site() -> LoadedConfig:
    config = Config.from_mapping(
        {
            "controller": {"url": "https://unifi.example", "api_key": "k"},
            "sites": {"default": {"wlans": {"SSID-1": "Standard"}}},
        }
    )
    return LoadedConfig(
        config=config, location=ConfigLocation(Path("/cfg/config.yaml"), legacy=False), env_ssh_password=None
    )


@pytest.mark.parametrize(
    "call",
    [lambda: resolve_site(FixtureApi(), "q" * 3000), lambda: select_sites(configured_site(), ["q" * 3000], given())],
)
def test_a_long_site_selector_never_displaces_the_sentence_around_it(call: Callable[[], object]) -> None:
    with pytest.raises(ConfigError) as raised:
        call()
    line = error_line(raised.value)
    assert line.endswith((" on this controller", " is not a configured site id"))
    assert "'" + "q" * 64 + "…" in line and len(line) < len(PREFIX) + 150


def test_a_long_description_shared_by_two_sites_never_displaces_the_sentence_around_it() -> None:
    description = "q" * 100

    class TwoSites(FixtureApi):
        def sites(self) -> ParsedList[Site]:
            first = Site(id="a", description=description, hidden_id=None, device_count=0)
            second = Site(id="b", description=description, hidden_id=None, device_count=0)
            return ParsedList(items=(first, second), problems=())

    with pytest.raises(ConfigError) as raised:
        resolve_site(TwoSites(), description)
    assert raised.value.detail == "'" + "q" * 64 + "… matches more than one site; use the site id"


def test_a_selector_is_shown_as_typed_and_escaped() -> None:
    with pytest.raises(ConfigError) as raised:
        resolve_site(FixtureApi(), "a\x1b[31m\nb")
    assert raised.value.detail == "no site 'a\\x1b[31m\\nb' on this controller"


def test_a_trust_refusal_names_a_long_store_by_its_start_and_its_file_name() -> None:
    store = PurePath("/" + "d" * 2000 + "/known_hosts")
    decision = plan_trust([held(cand(1)), held(cand(2))], [cand(1)], NO_EXPECTATION, store)
    assert isinstance(decision, Refused)
    assert decision.reason.startswith("several entries are stored for this access point (alias ")
    assert f" in {bounded_path(str(store))}" in decision.reason and decision.reason.endswith("/known_hosts")


def test_a_site_id_of_the_longest_valid_length_is_shown_whole_in_quotes() -> None:
    site_id = "a" * 63 + "Z"
    assert bounded_repr(site_id) == repr(site_id)
    assert bounded_repr("a" * 200) == "'" + "a" * 64 + "…"


def test_the_path_bound_leaves_room_for_the_name_that_is_never_cut() -> None:
    assert MAX_PATH_CHARS > NAME_MAX + 1
