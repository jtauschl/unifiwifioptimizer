import io
from pathlib import Path

import pytest

from unifiwifioptimizer.cli import init_command
from unifiwifioptimizer.cli import main as cli
from unifiwifioptimizer.cli.exit_codes import ExitCode
from unifiwifioptimizer.cli.init_command import initial_config_text, run_init
from unifiwifioptimizer.config.loader import parse_yaml
from unifiwifioptimizer.config.schema import Config
from unifiwifioptimizer.domain.errors import ConfigError


def test_initial_config_text_is_accepted_by_the_strict_loader_and_schema() -> None:
    text = initial_config_text("https://unifi.example:8443", 'key"with\\quotes', "SHA256:" + "A" * 43)
    config = Config.from_mapping(parse_yaml(text))
    assert config.controller.port == 8443 and config.controller.api_key.reveal() == 'key"with\\quotes'
    assert config.controller.cert_fingerprint is not None and config.sites == {}
    assert "cert_fingerprint" not in initial_config_text("https://u", "k", None)
    comment = "# Sites go under this key; the skeleton the config subcommand prints is indented to sit under it."
    assert comment in initial_config_text("https://u", "k", None).splitlines()


def test_init_text_plus_config_skeleton_round_trips_through_the_loader() -> None:
    from tests.unit.test_cli_commands import FixtureApi
    from unifiwifioptimizer.app.use_cases import show_site
    from unifiwifioptimizer.config.schema import SshAuth
    from unifiwifioptimizer.report.skeleton import render_skeleton

    text = initial_config_text("https://unifi.example:8443", "k", None)
    text += render_skeleton(show_site(FixtureApi(), "default", with_mgmt=True))
    config = Config.from_mapping(parse_yaml(text))
    site = config.sites["default"]
    assert site.ssh is not None and site.ssh.auth is SshAuth.CONTROLLER and site.scan_passes == 3
    assert set(site.wlans) == {"SSID-1", "SSID-2", "SSID-3", "SSID-4", "SSID-5"} and set(site.wlans.values()) == {
        "Standard"
    }
    assert site.neighbors == {"AP-1": frozenset(), "AP-2": frozenset(), "AP-3": frozenset(), "AP-4": frozenset()}


@pytest.mark.security("T13")
def test_run_init_validates_before_writing(monkeypatch: pytest.MonkeyPatch) -> None:
    written: list[tuple[Path, str]] = []
    monkeypatch.setattr(init_command, "write_new_private_file", lambda path, text: written.append((path, text)))
    answers = iter(["https://unifi.example", ""])
    path = Path("/cfg/unifiwifioptimizer/config.yaml")
    monkeypatch.setattr(Path, "exists", lambda self: False)
    assert run_init(path, prompt=lambda _p: next(answers), secret_prompt=lambda _p: "k") == path
    assert written and written[0][0] == path and 'api_key: "k"' in written[0][1]
    with pytest.raises(ConfigError, match=r"controller\.url"):
        run_init(path, prompt=lambda _p: "ftp://x", secret_prompt=lambda _p: "k")
    assert len(written) == 1


@pytest.mark.security("T13")
def test_run_init_refuses_an_existing_file(tmp_path: Path) -> None:
    existing = tmp_path / "config.yaml"
    existing.write_text("a: 1\n")
    with pytest.raises(ConfigError, match="already exists"):
        run_init(existing, prompt=lambda _p: "x", secret_prompt=lambda _p: "y")
    assert existing.read_text() == "a: 1\n"


def test_init_subcommand_reports_the_written_path(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "run_init", lambda path: path)
    assert cli.main(["--config-file", "/tmp/new.yaml", "init"]) == ExitCode.OK
    assert "wrote /tmp/new.yaml (mode 0600)" in capsys.readouterr().err


def test_init_targets_the_default_location_even_when_only_a_legacy_file_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    legacy = tmp_path / "home" / ".local" / "share" / "unifiwifioptimizer" / "config.yaml"
    legacy.parent.mkdir(parents=True)
    legacy.write_text("controller: {url: https://unifi.example, api_key: k}\n")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    seen: list[Path] = []

    def record(path: Path) -> Path:
        seen.append(path)
        return path

    monkeypatch.setattr(cli, "run_init", record)
    assert cli.main(["init"]) == ExitCode.OK
    assert seen == [tmp_path / "config" / "unifiwifioptimizer" / "config.yaml"]


def test_init_whose_input_ends_at_the_first_question_says_so_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "cfg" / "config.yaml"
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert cli.main(["--config-file", str(target), "init"]) == ExitCode.ENVIRONMENT
    err = capsys.readouterr().err
    assert (
        err.startswith("unifiwifioptimizer: error: the input of init ended before the setup was finished")
        and "run it in a terminal" in err
    )
    assert "Traceback" not in err and not target.exists() and not target.parent.exists()


def test_init_whose_input_ends_at_a_later_question_gets_the_same_answer(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def ended(_path: Path) -> Path:
        raise EOFError

    monkeypatch.setattr(cli, "run_init", ended)
    assert cli.main(["--config-file", "/tmp/never.yaml", "init"]) == ExitCode.ENVIRONMENT
    assert "run it in a terminal" in capsys.readouterr().err


FINGERPRINT_PROMPT = "Certificate fingerprint ({command} prints it; empty for CA verification): "


def asked_by_init(url: str, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The questions `run_init` asks for a typed URL; the write is stubbed."""
    monkeypatch.setattr(init_command, "write_new_private_file", lambda path, text: None)
    asked: list[str] = []
    answers = iter([url, ""])

    def prompt(text: str) -> str:
        asked.append(text)
        return next(answers)

    run_init(Path("/cfg/config.yaml"), prompt=prompt, secret_prompt=lambda _p: "key")
    return asked


@pytest.mark.parametrize("url", ["https://unifi.example", "https://unifi.example:8443", "https://10.0.0.1:8443"])
def test_the_fingerprint_question_names_the_command_for_the_url_just_typed(
    url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = f"`unifiwifioptimizer controller-fingerprint --url={url}`"
    assert asked_by_init(url, monkeypatch)[1] == FINGERPRINT_PROMPT.format(command=command)


@pytest.mark.parametrize("url", ["unifi.example", "http://unifi.example", "", "https://u/path", "https://my host"])
def test_a_url_the_tool_would_refuse_stops_init_before_the_key_and_the_fingerprint_are_asked(
    url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[str] = []
    monkeypatch.setattr(init_command, "write_new_private_file", lambda path, text: pytest.fail("written"))

    def prompt(text: str) -> str:
        asked.append(text)
        return url

    with pytest.raises(ConfigError, match=r"controller\.url"):
        run_init(Path("/cfg/config.yaml"), prompt=prompt, secret_prompt=lambda _p: pytest.fail("the key was asked"))
    assert asked == ["Controller URL (https://host[:port]): "]


def test_init_through_main_asks_for_the_fingerprint_of_the_url_it_was_given_whatever_file_it_writes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    asked: list[str] = []
    answers = iter(["https://unifi.example", ""])

    def prompt(text: str) -> str:
        asked.append(text)
        return next(answers)

    real = run_init
    monkeypatch.setattr(cli, "run_init", lambda path: real(path, prompt=prompt, secret_prompt=lambda _p: "key"))
    target = tmp_path / "home`config.yaml"
    assert cli.main(["--config-file", str(target), "init"]) == ExitCode.OK
    assert asked[1] == FINGERPRINT_PROMPT.format(
        command="`unifiwifioptimizer controller-fingerprint --url=https://unifi.example`"
    )
