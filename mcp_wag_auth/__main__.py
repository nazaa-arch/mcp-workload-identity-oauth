"""Module entrypoint for `python -m mcp_wag_auth`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
