"""harness_lib: shared code for the harness plugin's hooks and bin tools (Python 3.9, stdlib)."""

import os
import sys


def bootstrap():
    """Put this package's parent on sys.path (bin tools and hooks call it via a 3-line stub)."""
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if here not in sys.path:
        sys.path.insert(0, here)
