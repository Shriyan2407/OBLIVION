"""Make the `oblivion` package importable when running examples directly."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))
