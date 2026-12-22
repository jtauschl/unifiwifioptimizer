"""The line the command line prints for an error that ended the run."""

from unifiwifioptimizer.domain.commands import PROGRAM
from unifiwifioptimizer.domain.errors import MAX_ERROR_CHARS, LocatedError, UwoError
from unifiwifioptimizer.report.safe_text import bounded_path, safe_text


def error_line(error: UwoError) -> str:
    """An external token is bounded at its own length and a text of the tool's own is whole: the path of a
    `LocatedError` is cut in the middle at `MAX_PATH_CHARS`, so the diagnosis behind it keeps its `MAX_ERROR_CHARS`.
    The text of any other error is the tool's own sentence; it has one bound, and it reaches the terminal through
    `safe_text` like every external string."""
    if isinstance(error, LocatedError):
        body = f"{bounded_path(error.path)}: {safe_text(error.detail, max_chars=MAX_ERROR_CHARS)}"
    else:
        body = safe_text(str(error), max_chars=MAX_ERROR_CHARS)
    return f"{PROGRAM}: error: {body}"
