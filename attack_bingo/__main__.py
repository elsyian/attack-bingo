"""Allow ``python -m attack_bingo``."""

import sys

from attack_bingo.cli import main

if __name__ == "__main__":
    sys.exit(main())
