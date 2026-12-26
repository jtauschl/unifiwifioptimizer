"""Progress on stderr with a single updating scan line in interactive terminals."""

import os
from collections.abc import Mapping
from typing import TextIO

from unifiwifioptimizer.cli.console import Console, console
from unifiwifioptimizer.domain.scan import FAILURE_ADVICE, ScanFailure, ScanPass
from unifiwifioptimizer.ports.progress import Phase, ScanPosition
from unifiwifioptimizer.report.safe_text import cell_width, fit_cells, safe_text
from unifiwifioptimizer.report.style import takes_control_sequences

MAX_CAUSE_CHARS = 240
_SCANNING = "  Scanning"

_PHASE_WORDS: Mapping[Phase, str] = {
    Phase.CONFIG: "reading the configuration",
    Phase.ENVIRONMENT: "checking ssh",
    Phase.READING_SITE: "reading site {}",
    Phase.HOST_KEYS: "checking host keys",
    Phase.KEYSCAN: "reading the host key of {}",
}


def status_line(who: str, position: str, scan_pass: str, max_cells: int) -> str:
    """`Scanning <who><position><pass>` in `max_cells` cells. A narrower terminal loses the pass, then the position,
    then the end of the name, and keeps `Scanning` last."""
    start = f"{_SCANNING} "
    for text in (f"{start}{who}{position}{scan_pass}", f"{start}{who}{position}", f"{start}{who}"):
        if cell_width(text) <= max_cells:
            return text
    label = fit_cells(who, max(0, max_cells - cell_width(start)))
    return f"{start}{label}" if label else fit_cells(_SCANNING, max_cells)


class StderrProgress:
    def __init__(self, stream: TextIO | None = None, environ: Mapping[str, str] | None = None) -> None:
        self._console = Console(stream) if stream is not None else console
        self._interactive = takes_control_sequences(self._console.stream, os.environ if environ is None else environ)
        self._active = 0
        self._done = 0
        self._concurrent = False
        self._who = ""
        self._position = ScanPosition(ap_index=0, ap_total=0, pass_index=0, passes=0)

    def _say(self, text: str) -> None:
        self._console.line(text)

    def finish(self) -> None:
        """Ends an unfinished status line, so an error message never continues it."""
        self._console.end_line()

    def phase_started(self, phase: Phase, subject: str | None) -> None:
        self._say(f"  {_PHASE_WORDS[phase].format(safe_text(subject or ''))}...")

    def site_started(self, site_id: str, scanning: bool) -> None:
        if scanning:
            self._say(f"  scanning site {safe_text(site_id)}...")
            self._say("  a scan takes each radio off-channel briefly; clients on it lose service for that time")

    def scan_started(self, ap_name: str, position: ScanPosition) -> None:
        if not self._active:
            self._done = 0
            self._concurrent = False
        self._active += 1
        self._concurrent = self._concurrent or self._active > 1
        self._who = ap_name
        self._position = position
        self._redraw()

    def scan_finished(self, ap_name: str, outcome: ScanPass | ScanFailure) -> None:
        self._active -= 1
        self._done += 1
        if isinstance(outcome, ScanFailure):
            advice = FAILURE_ADVICE[outcome.kind]
            cause = (
                f": {safe_text(outcome.detail, max_chars=MAX_CAUSE_CHARS)}"
                if advice.show_detail and outcome.detail
                else ""
            )
            scan_pass = f"pass {self._position.pass_index + 1}/{self._position.passes}"
            self._say(f"    {safe_text(ap_name)}: scan failed ({advice.words}, {scan_pass}){cause}")
        if self._concurrent:
            self._redraw()

    def analysis_started(self, site_id: str) -> None:
        self._say(f"  analyzing site {safe_text(site_id)}...")

    def _redraw(self) -> None:
        if not self._interactive:
            return
        try:
            columns = os.get_terminal_size(self._console.stream.fileno()).columns
        except (OSError, ValueError):
            columns = 80
        total = self._position.ap_total
        if self._concurrent:
            who, position = f"{total} access points", f" · {self._done} of {total} done"
        else:
            who, position = safe_text(self._who, 64), f" · AP {self._position.ap_index + 1} of {total}"
        scan_pass = f" · pass {self._position.pass_index + 1}/{self._position.passes}"
        # The last column stays free: a line that fills it wraps on some terminals.
        self._console.status(status_line(who, position, scan_pass, max(1, columns - 1)))
