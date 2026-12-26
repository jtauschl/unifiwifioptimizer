"""Emphasis for the check marks that open a report row. The renderers stay plain text; the command line
applies this only where a person reads the output."""

import re
from collections.abc import Mapping
from typing import TextIO

# Bold and no color: no palette entry reaches 4.5:1 (WCAG 2.2 SC 1.4.3) on both a light and a dark theme, and
# the tool cannot know which one it prints on.
_ACTION_MARK = re.compile(r"^( +)([✗!*])(?= )", re.MULTILINE)


def takes_control_sequences(stream: TextIO, environ: Mapping[str, str]) -> bool:
    """A terminal that is not `dumb`."""
    return stream.isatty() and environ.get("TERM") != "dumb"


def wants_emphasis(stream: TextIO, environ: Mapping[str, str]) -> bool:
    """A terminal that takes control sequences, unless the user opted out (NO_COLOR, https://no-color.org)."""
    return takes_control_sequences(stream, environ) and not environ.get("NO_COLOR")


def emphasize(text: str) -> str:
    return _ACTION_MARK.sub(lambda match: f"{match[1]}\x1b[1m{match[2]}\x1b[0m", text)
