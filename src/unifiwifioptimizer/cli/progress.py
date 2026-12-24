"""Progress on stderr with a single updating scan line in interactive terminals."""

import os
import sys
from typing import TextIO

from unifiwifioptimizer.domain.scan import FAILURE_ADVICE, ScanFailure, ScanPass
from unifiwifioptimizer.report.safe_text import cell_width, fit_cells, safe_text

MAX_CAUSE_CHARS = 240


class StderrProgress:
    def __init__(self, stream: TextIO | None = None) -> None:
        self._stream = stream if stream is not None else sys.stderr
        self._interactive = self._stream.isatty()
        self._status_width = 0
        self._active = 0
        self._pass_of: dict[str, tuple[int, int]] = {}

    def _say(self, text: str) -> None:
        self._clear_status()
        print(text, file=self._stream, flush=True)

    def _clear_status(self) -> None:
        if self._status_width:
            self._stream.write("\r" + " " * self._status_width + "\r")
            self._stream.flush()
            self._status_width = 0

    def finish(self) -> None:
        """Ends an unfinished status line, so an error message never continues it."""
        self._clear_status()

    def site_started(self, site_id: str, scanning: bool) -> None:
        what = "reading and scanning" if scanning else "reading"
        self._say(f"  {what} site {safe_text(site_id)}...")
        if scanning:
            self._say("  a scan takes each radio off-channel briefly; clients on it lose service for that time")

    def scan_started(self, ap_name: str, pass_index: int, passes: int) -> None:
        self._active += 1
        self._pass_of[ap_name] = (pass_index, passes)
        if not self._interactive:
            return
        try:
            columns = os.get_terminal_size(self._stream.fileno()).columns
        except (OSError, ValueError):
            columns = 80
        prefix, suffix = "  Scanning ", f" · pass {pass_index + 1}/{passes}"
        label_columns = max(1, columns - cell_width(prefix) - cell_width(suffix))
        who = safe_text(ap_name, 64) if self._active == 1 else f"{self._active} access points"
        label = fit_cells(who, max(1, label_columns - 1))
        line = fit_cells(f"{prefix}{label}{suffix}", max(1, columns - 1))
        line_width = cell_width(line)
        self._stream.write("\r" + line + " " * max(0, self._status_width - line_width))
        self._stream.flush()
        self._status_width = line_width

    def scan_finished(self, ap_name: str, outcome: ScanPass | ScanFailure) -> None:
        self._active -= 1
        if isinstance(outcome, ScanFailure):
            pass_index, passes = self._pass_of[ap_name]
            advice = FAILURE_ADVICE[outcome.kind]
            cause = (
                f": {safe_text(outcome.detail, max_chars=MAX_CAUSE_CHARS)}"
                if advice.show_detail and outcome.detail
                else ""
            )
            self._say(f"    {safe_text(ap_name)}: scan failed ({advice.words}, pass {pass_index + 1}/{passes}){cause}")

    def analysis_started(self, site_id: str) -> None:
        self._say(f"  analyzing site {safe_text(site_id)}...")
