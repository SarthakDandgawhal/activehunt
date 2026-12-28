"""Logging configuration shared by all CLI commands."""

from __future__ import annotations

import logging
import sys
from pathlib import Path


def setup_logging(verbose: bool = False, debug: bool = False, log_file: str | Path | None = None) -> None:
    logger = logging.getLogger("activehunt")
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass
    level = logging.DEBUG if debug else (logging.INFO if verbose else logging.WARNING)
    logger.setLevel(level)
    logger.propagate = False

    stream_handler = logging.StreamHandler(sys.stderr)
    stream_handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
    logger.addHandler(stream_handler)

    if log_file:
        path = Path(log_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(path, encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        logger.addHandler(file_handler)

    # Impacket is chatty at DEBUG level; keep it quiet unless debugging.
    impacket_logger = logging.getLogger("impacket")
    impacket_logger.handlers.clear()
    impacket_logger.addHandler(stream_handler)
    impacket_logger.setLevel(logging.DEBUG if debug else logging.ERROR)
    impacket_logger.propagate = False
