"""Process exit codes.

Every value is part of the public contract: scripts wrapping the tool branch on them, so a value is
never renumbered. `EXIT_CODES` is the one table the help screens and the README read.
"""

from dataclasses import dataclass
from enum import IntEnum


class ExitCode(IntEnum):
    OK = 0
    UNEXPECTED_ERROR = 1
    USAGE = 2
    CONFIG = 3
    TLS = 4
    HOST_KEY = 5
    PARTIAL = 6
    ENVIRONMENT = 7
    INTERRUPTED = 130


@dataclass(frozen=True, slots=True)
class ExitCodeDoc:
    """`meaning` is the word of the README table; `help` is the sentence the help screens print."""

    meaning: str
    help: str


EXIT_CODES: dict[ExitCode, ExitCodeDoc] = {
    ExitCode.OK: ExitCodeDoc("ok", "done, nothing missing"),
    ExitCode.UNEXPECTED_ERROR: ExitCodeDoc("unexpected error", "something the tool did not foresee"),
    ExitCode.USAGE: ExitCodeDoc("usage", "bad command line"),
    ExitCode.CONFIG: ExitCodeDoc("configuration", "a problem with the file, a key or a site"),
    ExitCode.TLS: ExitCodeDoc("TLS", "the TLS policy refused the controller connection"),
    ExitCode.HOST_KEY: ExitCodeDoc("host keys", "a host key blocked an access point"),
    ExitCode.PARTIAL: ExitCodeDoc("partial", "the report exists, but a finding says what is missing"),
    ExitCode.ENVIRONMENT: ExitCodeDoc(
        "environment", "tool missing or too old, or setup could not ask or its input ended early"
    ),
    ExitCode.INTERRUPTED: ExitCodeDoc("interrupted", "Ctrl-C"),
}

# Membership gives a subcommand its exit-code block; the others print none.
SUBCOMMAND_EXITS: dict[str, tuple[ExitCode, ...]] = {
    "run": tuple(ExitCode),
    "trust-host-keys": (
        ExitCode.OK,
        ExitCode.UNEXPECTED_ERROR,
        ExitCode.USAGE,
        ExitCode.CONFIG,
        ExitCode.TLS,
        ExitCode.HOST_KEY,
        ExitCode.ENVIRONMENT,
        ExitCode.INTERRUPTED,
    ),
}

SUBCOMMAND_HELP_OVERRIDES: dict[tuple[str, ExitCode], str] = {
    ("run", ExitCode.HOST_KEY): "no access point could be verified: a host key was the reason",
    ("run", ExitCode.ENVIRONMENT): "ssh, ssh-keyscan or askpass helper missing, or ssh not 8.4 or newer",
    ("trust-host-keys", ExitCode.HOST_KEY): "an access point could not be handled",
    ("trust-host-keys", ExitCode.ENVIRONMENT): "ssh-keyscan not found",
}


def epilog(subcommand: str | None = None) -> str:
    """The exit-code block of a help screen: all codes for the top level, the subcommand's own codes otherwise."""
    codes = SUBCOMMAND_EXITS.get(subcommand, tuple(ExitCode)) if subcommand else tuple(ExitCode)
    lines = ["exit codes:"]
    for code in codes:
        sentence = SUBCOMMAND_HELP_OVERRIDES.get((subcommand or "", code), EXIT_CODES[code].help)
        lines.append(f"  {int(code):<4}{sentence}")
    return "\n".join(lines)
