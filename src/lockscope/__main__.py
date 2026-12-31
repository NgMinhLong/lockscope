"""Entry point for `python -m lockscope`."""

from __future__ import annotations

import sys

from lockscope.cli import main

if __name__ == "__main__":
    sys.exit(main())
