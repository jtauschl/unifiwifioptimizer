"""`init`: write a first configuration file interactively, never over an existing one."""

from collections.abc import Callable
from pathlib import Path

from unifiwifioptimizer.config.loader import parse_yaml, write_new_private_file
from unifiwifioptimizer.config.schema import Config, parse_api_key, parse_controller_url
from unifiwifioptimizer.domain.commands import controller_fingerprint_for
from unifiwifioptimizer.domain.errors import ConfigError
from unifiwifioptimizer.report.skeleton import yaml_scalar

Prompt = Callable[[str], str]


def initial_config_text(url: str, api_key: str, fingerprint: str | None) -> str:
    """The minimal file; the parser must accept it, so every value goes through the strict scalar quoting."""
    lines = ["controller:", f"  url: {yaml_scalar(url)}", f"  api_key: {yaml_scalar(api_key)}"]
    if fingerprint:
        lines.append(f"  cert_fingerprint: {yaml_scalar(fingerprint)}")
    lines += [
        "",
        "# Sites go under this key; the skeleton the config subcommand prints is indented to sit under it.",
        "sites:",
        "",
    ]
    return "\n".join(lines)


def run_init(path: Path, *, prompt: Prompt, secret_prompt: Prompt) -> Path:
    """Ask for the controller URL, the API key and an optional certificate fingerprint; validate; write 0600."""
    try:
        path.stat()
    except (FileNotFoundError, NotADirectoryError):
        pass
    except OSError as exc:
        raise ConfigError(str(path), f"cannot check whether it exists ({exc.strerror})") from None
    else:
        raise ConfigError(str(path), "already exists; remove it first or edit it in place")
    url = prompt("Controller URL (https://host[:port]): ").strip()
    parse_controller_url(url, "controller.url")
    api_key = secret_prompt("API key (input hidden): ").strip()
    parse_api_key(api_key, "controller.api_key")
    fingerprint = prompt(
        f"Certificate fingerprint ({controller_fingerprint_for(url)} prints it; empty for CA verification): "
    ).strip()
    text = initial_config_text(url, api_key, fingerprint or None)
    Config.from_mapping(parse_yaml(text, "init"))
    write_new_private_file(path, text)
    return path
