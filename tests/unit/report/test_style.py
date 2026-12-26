"""The marks that ask for action are bold, in the terminal's own foreground; nothing else changes."""

import io

import pytest

from unifiwifioptimizer.report.style import emphasize, wants_emphasis

ESC = "\x1b"


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.mark.parametrize("mark", ["✗", "!", "*"])
def test_a_mark_that_asks_for_action_is_bold_and_reset(mark: str) -> None:
    row = f"    {mark} Transmit Power   6 dBm"
    assert emphasize(row) == f"    {ESC}[1m{mark}{ESC}[0m Transmit Power   6 dBm"


@pytest.mark.parametrize("mark", ["✓", "?", "·", "-"])
def test_every_other_mark_stays_as_the_terminal_prints_text(mark: str) -> None:
    row = f"    {mark} Transmit Power   6 dBm"
    assert emphasize(row) == row


def test_only_the_leading_mark_of_an_indented_row_is_bold() -> None:
    text = "  5 GHz\n    ✗ Channel   44 → 100 (set fixed)\n        → AP settings ! x ✗\nplain ✗ line\n"
    out = emphasize(text)
    assert out.splitlines()[0] == "  5 GHz"
    assert out.splitlines()[1].startswith(f"    {ESC}[1m✗{ESC}[0m Channel")
    assert out.splitlines()[2] == "        → AP settings ! x ✗"
    assert out.splitlines()[3] == "plain ✗ line"


def test_text_without_marks_is_unchanged() -> None:
    assert emphasize("━━━━\n  Site  default\n") == "━━━━\n  Site  default\n"


@pytest.mark.parametrize(
    ("environ", "expected"),
    [
        ({}, True),
        ({"TERM": "xterm-256color"}, True),
        ({"NO_COLOR": "1"}, False),
        ({"TERM": "dumb"}, False),
        ({"NO_COLOR": ""}, True),
    ],
)
def test_emphasis_is_for_terminals_unless_the_user_opts_out(environ: dict[str, str], expected: bool) -> None:
    assert wants_emphasis(Terminal(), environ) is expected


def test_redirected_output_is_never_emphasized() -> None:
    assert wants_emphasis(io.StringIO(), {}) is False
