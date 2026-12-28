"""Allow running ActiveHunt with `python -m activehunt`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
