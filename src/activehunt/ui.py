"""Terminal output helpers. No third-party dependencies."""

from __future__ import annotations

import os
import sys
from typing import Any, Sequence

from .util import truncate


class Console:
    def __init__(self, color: bool | None = None, stream: Any = None):
        self.stream = stream or sys.stdout
        if color is None:
            color = self._supports_color()
        self.color = color

    def _supports_color(self) -> bool:
        if os.environ.get("NO_COLOR"):
            return False
        try:
            return bool(self.stream.isatty())
        except Exception:
            return False

    def _style(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def line(self, text: str = "") -> None:
        print(text, file=self.stream)

    def heading(self, text: str) -> None:
        self.line("")
        self.line(self._style(text, "1;36"))

    def step(self, text: str) -> None:
        self.line(self._style(text, "1"))

    def success(self, text: str) -> None:
        self.line(self._style("[ok] ", "32") + text)

    def info(self, text: str) -> None:
        self.line(self._style("[i] ", "36") + text)

    def warn(self, text: str) -> None:
        self.line(self._style("[!] ", "33") + text)

    def error(self, text: str) -> None:
        print(self._style("[error] ", "31") + text, file=sys.stderr)

    def detail(self, text: str) -> None:
        self.line(self._style(text, "2"))

    def status(self, state: str, text: str) -> None:
        """Print a check result with state in {ok, warn, fail}."""
        if state == "ok":
            self.line(self._style("[ok]   ", "32") + text)
        elif state == "warn":
            self.line(self._style("[warn] ", "33") + text)
        else:
            self.line(self._style("[fail] ", "31") + text)

    def table(self, headers: Sequence[str], rows: Sequence[Sequence[Any]], max_width: int = 52) -> None:
        clean_rows = [[truncate("" if cell is None else str(cell), max_width) for cell in row] for row in rows]
        widths = [len(str(header)) for header in headers]
        for row in clean_rows:
            for index, cell in enumerate(row):
                if index < len(widths):
                    widths[index] = max(widths[index], len(cell))
        header_line = "  ".join(str(header).ljust(widths[index]) for index, header in enumerate(headers)).rstrip()
        self.line(self._style(header_line, "1"))
        self.line(self._style("  ".join("-" * width for width in widths), "2"))
        for row in clean_rows:
            self.line("  ".join(cell.ljust(widths[index]) for index, cell in enumerate(row)).rstrip())
