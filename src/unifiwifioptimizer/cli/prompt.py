"""Questions to the person at the terminal. They go to stderr, so a redirected report stays a report, and the
answer is read from stdin; without terminals on both the answer is "no", said with its warning lines and the
non-interactive way to answer."""

import getpass
import sys
import warnings
from collections.abc import Callable

from unifiwifioptimizer.app.trust import Prompt
from unifiwifioptimizer.cli.console import console
from unifiwifioptimizer.domain.commands import PROGRAM
from unifiwifioptimizer.domain.errors import ToolEnvironmentError
from unifiwifioptimizer.report.safe_text import safe_text

MAX_PROMPT_CHARS = 2048
FINGERPRINT_PREFIX_CHARS = 8


def can_ask() -> bool:
    return sys.stdin.isatty() and sys.stderr.isatty()


def terminal_confirm(prompt: Prompt) -> bool:
    """`y/N` where the tool verified the new key itself. Where the person is the only check, or a stored key is
    overwritten (`prompt.kind.typed_answer`), the first characters of the new key's SHA-256 must be typed after the
    warning lines: a guard against answering by routine, not a verification. EOF (Ctrl-D) and anything else is a
    decline."""
    text = safe_text(prompt.text, max_chars=MAX_PROMPT_CHARS)
    warning = [safe_text(line, max_chars=MAX_PROMPT_CHARS) for line in prompt.warning]
    if not can_ask():
        console.line(f"{PROGRAM}: {text} — no terminal to ask; declined")
        for line in warning:
            console.line(f"{PROGRAM}: {line}")
        console.line(f"{PROGRAM}: {safe_text(prompt.unattended, max_chars=MAX_PROMPT_CHARS)}")
        return False
    for line in warning:
        console.line(line)
    if not prompt.kind.typed_answer:
        return _answer(f"{text} [y/N] ").lower() in ("y", "yes")
    expected = prompt.new_fingerprint.removeprefix("SHA256:")[:FINGERPRINT_PREFIX_CHARS]
    typed = _answer(
        f"{text}\nType the first {FINGERPRINT_PREFIX_CHARS} characters of the new key after SHA256: "
        f"({safe_text(expected, max_chars=MAX_PROMPT_CHARS)}) to {prompt.kind.action} it, anything else declines: "
    )
    return typed == expected


def _answer(question: str) -> str:
    return _read_at_terminal(question).strip()


def _read_at_terminal(question: str) -> str:
    console.ask(question)
    line = sys.stdin.readline()
    # At end of input no line feed was typed, so the question stays open for the next line to end.
    if line.endswith("\n"):
        console.answered()
    return line


def init_question(question: str) -> str:
    """A question of `init` on stderr; end of input raises `EOFError`."""
    line = _read_at_terminal(question)
    if not line:
        raise EOFError
    return line.rstrip("\n")


def init_secret(question: str) -> str:
    """The hidden answer; where the terminal cannot hide it, nothing is read."""
    console.prompt_opened()
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            answer = getpass.getpass(question, stream=sys.stderr)
        except getpass.GetPassWarning:
            console.answered()
            raise ToolEnvironmentError(
                "setup could not ask for the API key without showing it; pipe the three answers to init"
            ) from None
    console.answered()
    return answer


def init_prompts() -> tuple[Callable[[str], str], Callable[[str], str]]:
    """The prompt and the secret prompt of `init`, chosen once. With stdin on a terminal, the questions need stderr
    there too. With stdin elsewhere, the three answers are read from it and no question is printed."""
    if sys.stdin.isatty():
        if not sys.stderr.isatty():
            raise ToolEnvironmentError(
                "setup could not ask: stderr is not a terminal; run init with stderr on the terminal, "
                "or pipe the three answers to it"
            )
        return init_question, init_secret
    piped = _piped_reader()
    return piped, piped


def _piped_reader() -> Callable[[str], str]:
    """Says what it reads before the first read, so a run that stops earlier announces nothing."""
    announced = False

    def read(_question: str) -> str:
        nonlocal announced
        if not announced:
            announced = True
            console.line(
                f"{PROGRAM}: reading the controller URL, the API key and the certificate fingerprint from "
                "standard input, one per line"
            )
        line = sys.stdin.readline()
        if not line:
            raise EOFError
        return line.rstrip("\n")

    return read
