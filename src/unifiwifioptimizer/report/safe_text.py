"""Terminal-safe rendering of strings that came from the controller or an access point."""

import re
import unicodedata

from unifiwifioptimizer.domain.errors import MAX_PATH_CHARS

MAX_CHARS = 64
# The longest file name on the supported file systems (`NAME_MAX`): a cut path keeps this much of its end, so the last
# segment of a file path is never cut.
NAME_MAX = 255
_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")
# C0/C1 controls, DEL, surrogates, private use, unassigned, format characters (incl. every bidi control),
# and the line/paragraph separators that would break a table row.
UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
# The report's own line marks (check and recommendation status, finding severity, neighbor markers, the
# UI-path arrow, the rule). An external string that opens a report line must not start with one of them, or
# an access point named `→ AP settings → …` would read as the tool's own advice.
REPORT_MARKS = frozenset("✓✗?-·!*°~→━")


def _sanitized(value: str) -> str:
    return "".join("�" if unicodedata.category(char) in UNSAFE_CATEGORIES else char for char in _ANSI_RE.sub("", value))


def safe_text(value: str, max_chars: int = MAX_CHARS) -> str:
    """`value` with the ANSI escape sequences removed and every `UNSAFE_CATEGORIES` character turned into U+FFFD,
    truncated with an ellipsis; the bidirectional overrides and isolates that could reorder what the reader sees are
    format characters and fall under the replacement."""
    text = _sanitized(value)
    if len(text) > max_chars:
        return text[: max_chars - 1] + "…"
    return text


def bounded_path(value: str) -> str:
    """`value` sanitized like `safe_text` and, when longer than `MAX_PATH_CHARS`, cut in the middle: the first
    `MAX_PATH_CHARS - 1 - NAME_MAX` characters, an ellipsis and the last `NAME_MAX`. The end of a path is the part that
    tells files and keys apart (a file name, the deepest key), the start names the root (the element of a response),
    so both stay."""
    text = _sanitized(value)
    if len(text) <= MAX_PATH_CHARS:
        return text
    return text[: MAX_PATH_CHARS - 1 - NAME_MAX] + "…" + text[-NAME_MAX:]


def cell_width(value: str) -> int:
    """The terminal cells `value` takes: a combining character none, an East Asian wide or fullwidth one two, any
    other one."""
    return sum(
        0 if unicodedata.combining(char) else 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
        for char in value
    )


def fit_cells(value: str, max_cells: int) -> str:
    """The longest start of `value` that takes at most `max_cells` cells; a wide character that would cross the limit
    is left out whole."""
    shown: list[str] = []
    used = 0
    for char in value:
        width = cell_width(char)
        if used + width > max_cells:
            break
        shown.append(char)
        used += width
    return "".join(shown)


def bounded_repr(value: str, max_chars: int = MAX_CHARS) -> str:
    """`value` as the person typed it, quoted and escaped by `repr`, then bounded like `safe_text`: the bound applies
    after the escaping, which can expand the text, and the two quotes do not count against it."""
    return safe_text(repr(value), max_chars + 2)


# Characters that are not format characters but show nothing of their own, or nothing that could hide a
# mark: the Hangul fillers, the braille blank, the null notehead, and the combining marks (a nonspacing
# mark shows nothing of its own; the spacing and enclosing ones attach to the blank before them and are
# skipped too, erring towards the replacement). Skipped when looking for the first visible character, never
# replaced.
INVISIBLE_LEADERS = frozenset("\u115f\u1160\u3164\uffa0\u2800\U0001d159")
_COMBINING = frozenset({"Mn", "Mc", "Me"})


def hides_nothing(char: str) -> bool:
    """A blank, an invisible leader or a combining mark: a character that cannot stand between a mark and
    the eye."""
    return char.isspace() or char in INVISIBLE_LEADERS or unicodedata.category(char) in _COMBINING


def _first_visible(text: str) -> int:
    for index, char in enumerate(text):
        if not hides_nothing(char):
            return index
    return len(text)


def safe_line_start(value: str, max_chars: int = MAX_CHARS) -> str:
    """`safe_text` for a string that opens a report line: its first visible character becomes U+FFFD when it
    is one of `REPORT_MARKS`; leading blanks (also the no-break and ideographic spaces), combining marks and
    the invisible fillers do not hide it. Lookalike glyphs (`➔`, `✔`, `•`) are left alone: they are not the
    report's marks."""
    text = safe_text(value, max_chars)
    first = _first_visible(text)
    if first < len(text) and text[first] in REPORT_MARKS:
        return text[:first] + "�" + text[first + 1 :]
    return text
