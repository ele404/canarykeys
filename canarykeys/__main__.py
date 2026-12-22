"""Permette di lanciare il tool con: python -m canarykeys"""

import sys

from .cli import main

sys.exit(main())
