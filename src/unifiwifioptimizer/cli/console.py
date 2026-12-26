"""The one writer of the status line and of the prompts on stderr. It knows whether a line is open, so the next
line never continues it."""

import sys
from enum import Enum, auto
from typing import TextIO


class _Open(Enum):
    NOTHING = auto()
    STATUS = auto()
    PROMPT = auto()


class Console:
    def __init__(self, stream: TextIO | None = None) -> None:
        self._stream = stream
        self._open = _Open.NOTHING

    @property
    def stream(self) -> TextIO:
        return self._stream if self._stream is not None else sys.stderr

    def reset(self) -> None:
        self._open = _Open.NOTHING

    def end_line(self) -> None:
        """A prompt line gets its line feed; a status line is erased, so the cursor is in the first column."""
        if self._open is _Open.NOTHING:
            return
        self.stream.write("\n" if self._open is _Open.PROMPT else "\r\x1b[K")
        self.stream.flush()
        self._open = _Open.NOTHING

    def line(self, text: str) -> None:
        self.end_line()
        print(text, file=self.stream, flush=True)

    def status(self, text: str) -> None:
        """One line that the next `status` or `line` replaces; only for a terminal that takes control sequences."""
        if self._open is _Open.PROMPT:
            self.end_line()
        # Recorded before the write, so an interrupt in between still ends the line.
        self._open = _Open.STATUS
        self.stream.write(f"\r{text}\x1b[K")
        self.stream.flush()

    def ask(self, text: str) -> None:
        self.end_line()
        self._open = _Open.PROMPT
        self.stream.write(text)
        self.stream.flush()

    def prompt_opened(self) -> None:
        """A prompt that something else writes, such as `getpass`."""
        self.end_line()
        self._open = _Open.PROMPT

    def answered(self) -> None:
        """The person's line feed ended the prompt line."""
        self._open = _Open.NOTHING


console = Console()
