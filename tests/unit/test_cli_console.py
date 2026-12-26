"""An open status line or prompt is ended before anything else is written to stderr."""

import io
import os
import pty
import select
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from unifiwifioptimizer.cli.console import Console


def test_a_prompt_line_is_ended_with_a_line_feed_and_a_status_line_is_erased() -> None:
    out = io.StringIO()
    console = Console(out)
    console.ask("key? ")
    console.line("next")
    console.status("Scanning")
    console.line("after")
    console.line("plain")
    assert out.getvalue() == "key? \nnext\n\rScanning\x1b[K\r\x1b[Kafter\nplain\n"


def test_an_answered_prompt_gets_no_second_line_feed() -> None:
    out = io.StringIO()
    console = Console(out)
    console.ask("key? ")
    console.answered()
    console.line("next")
    assert out.getvalue() == "key? next\n"


# A new session has no controlling terminal; without one the line discipline sends no SIGINT for Ctrl-C.
CONTROLLING_TERMINAL = "import fcntl, termios\nfcntl.ioctl(0, termios.TIOCSCTTY, 0)\n"


# Bounds for a child that hangs, not timing claims: far above the start of an interpreter on a loaded runner.
CHILD_SECONDS = 30
EXIT_SECONDS = 10


def in_a_terminal(script: str, tmp_path: Path, *dialog: tuple[bytes, bytes]) -> tuple[bytes, int]:
    """`script` with stdin, stdout and stderr on one pseudo-terminal; for each (shown, keys) of `dialog` the keys
    are typed once the text is shown."""
    master, slave = pty.openpty()
    path = tmp_path / "child.py"
    path.write_text(CONTROLLING_TERMINAL + textwrap.dedent(script))
    child = subprocess.Popen(
        [sys.executable, str(path)], stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
        env={**os.environ, "HOME": str(tmp_path), "XDG_CONFIG_HOME": str(tmp_path / "cfg")},
    )  # fmt: skip
    os.close(slave)
    shown = b""
    pending = list(dialog)
    seen_until = 0
    deadline = time.monotonic() + CHILD_SECONDS
    try:
        while time.monotonic() < deadline:
            if not select.select([master], [], [], 0.1)[0]:
                if child.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            shown += chunk
            if pending and pending[0][0] in shown[seen_until:]:
                seen_until = len(shown)
                os.write(master, pending.pop(0)[1])
        child.wait(timeout=EXIT_SECONDS)
    finally:
        if child.poll() is None:
            child.kill()
        os.close(master)
    assert not pending, shown
    return shown.replace(b"\r\n", b"\n"), child.returncode


INIT = """
import sys
from unifiwifioptimizer.cli.main import main
sys.exit(main(["init"]))
"""

END_OF_INPUT = b"\x04"


def test_the_error_line_after_end_of_input_at_an_init_question_starts_a_line(tmp_path: Path) -> None:
    shown, code = in_a_terminal(INIT, tmp_path, (b"Controller URL", END_OF_INPUT))
    assert code == 7
    assert b"\nunifiwifioptimizer: error: the input of init ended" in shown


def test_the_word_after_ctrl_c_at_an_init_question_starts_a_line(tmp_path: Path) -> None:
    shown, code = in_a_terminal(INIT, tmp_path, (b"Controller URL", b"\x03"))
    assert code == 130
    assert b"\nunifiwifioptimizer: interrupted\n" in shown


@pytest.mark.security("T13")
def test_three_answers_typed_at_a_terminal_write_the_file_and_never_show_the_key(tmp_path: Path) -> None:
    shown, code = in_a_terminal(
        INIT,
        tmp_path,
        (b"Controller URL", b"https://unifi.example\n"),
        (b"API key (input hidden): ", b"the-key\n"),
        (b"Certificate fingerprint", b"\n"),
    )
    assert code == 0, shown
    assert b"the-key" not in shown
    assert b"(input hidden): \nCertificate fingerprint" in shown
    assert b"\nunifiwifioptimizer: wrote " in shown
    assert 'api_key: "the-key"' in (tmp_path / "cfg" / "unifiwifioptimizer" / "config.yaml").read_text()


def test_an_answer_ended_by_end_of_input_does_not_leave_its_line_open(tmp_path: Path) -> None:
    typed = b"abc" + END_OF_INPUT + END_OF_INPUT
    shown, code = in_a_terminal(INIT, tmp_path, (b"Controller URL", typed))
    assert code == 3, shown
    assert b"\nunifiwifioptimizer: error: " in shown


HOST_KEY_GATE = """
import argparse, sys
from tests.unit.app.test_trust_decision import cand, subject
from unifiwifioptimizer.app import trust
from unifiwifioptimizer.cli import main as cli
from unifiwifioptimizer.cli.progress import StderrProgress
from unifiwifioptimizer.cli.printed import printed_commands
trust.keyscan = lambda address, port, key_type=None: [cand(1)]
namespace = argparse.Namespace(config_file=None, known_hosts=None)
cli._host_key_gate(namespace, {"XDG_STATE_HOME": "STATE"}, printed_commands(None, None), StderrProgress())([subject()])
"""


def test_the_result_line_after_end_of_input_at_a_host_key_question_starts_a_line(tmp_path: Path) -> None:
    script = HOST_KEY_GATE.replace("STATE", str(tmp_path / "state"))
    root = Path(__file__).parents[2]
    script = f"import sys\nsys.path.insert(0, {str(root)!r})\n" + script
    shown, code = in_a_terminal(script, tmp_path, (b"declines: ", END_OF_INPUT))
    assert code == 0, shown
    assert b"\nunifiwifioptimizer: AP-1: declined" in shown
