"""``python3 -m medivote.cli``: run the command line."""

import sys

from .main import main

if __name__ == "__main__":
    sys.exit(main())
