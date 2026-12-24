"""Reading the transmit-power table back out of a rendered report, by the column budget the renderer states."""

from itertools import accumulate

from unifiwifioptimizer.domain.models import Band
from unifiwifioptimizer.report import text as report_text
from unifiwifioptimizer.report.safe_text import cell_width

COLUMN_WIDTHS = (
    report_text.TX_AP,
    report_text.TX_BAND,
    report_text.TX_MODE,
    report_text.TX_SET,
    report_text.TX_EFFECTIVE,
    report_text.TX_EIRP,
    report_text.TX_TARGET,
    report_text.TX_TARGET_EIRP,
)
FIRST_COLUMN = report_text.TX_INDENT + report_text.TX_MARK_CELLS
# Where each column starts: after the previous one and a gap of one cell.
STARTS = tuple(FIRST_COLUMN + offset for offset in (0, *accumulate(width + 1 for width in COLUMN_WIDTHS[:-1])))


def section(text: str) -> list[str]:
    """The lines of the table block under its two header lines, up to the blank line before what follows."""
    lines = text.splitlines()
    start = lines.index("  Transmit Power") + 5
    end = lines.index("", start)
    return lines[start:end]


def cell_slice(line: str, start: int, end: int) -> str:
    """The characters of `line` that lie in terminal cells `start` to `end` (exclusive), a wide one counted as two."""
    used = 0
    kept: list[str] = []
    for char in line:
        if start <= used < end:
            kept.append(char)
        used += cell_width(char)
    return "".join(kept)


def cells(line: str) -> list[str]:
    """The eight cells of a table line, cut at the columns' start cells."""
    bounds = (*STARTS, FIRST_COLUMN + sum(COLUMN_WIDTHS) + len(COLUMN_WIDTHS))
    return [cell_slice(line, bounds[index], bounds[index + 1]).strip() for index in range(len(COLUMN_WIDTHS))]


BAND_LABELS = frozenset(band.label for band in Band)


def entries(text: str) -> dict[tuple[str, str], tuple[list[str], str]]:
    """Each row by (access point, band): its cells (mode, set, effective, EIRP, target, target EIRP) and its note.
    A label wider than its column stands alone on the line above the cells; that pair is one row."""
    found: dict[tuple[str, str], tuple[list[str], str]] = {}
    key: tuple[str, str] | None = None
    label: str | None = None
    for line in section(text):
        row = cells(line)
        if line[report_text.TX_INDENT] != " " and row[1] not in BAND_LABELS:
            label = cell_slice(line, FIRST_COLUMN, cell_width(line)).strip()
        elif label is not None:
            assert row[0] == "" and row[1] in BAND_LABELS, line
            key = (label, row[1])
            found[key] = (row[2:], "")
            label = None
        elif line[report_text.TX_INDENT] != " ":
            key = (row[0], row[1])
            found[key] = (row[2:], "")
        else:
            assert key is not None, line
            found[key] = (found[key][0], f"{found[key][1]} {line.strip()}".strip())
    return found


def rows(text: str) -> dict[tuple[str, str], list[str]]:
    return {key: value[0] for key, value in entries(text).items()}


def row(text: str, ap: str, band: str) -> list[str]:
    return rows(text)[(ap, band)]


def note(text: str, ap: str, band: str) -> str:
    """The line under a row, empty where the row has none."""
    return entries(text)[(ap, band)][1]
