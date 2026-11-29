"""Collect metric-wise assessment on saved CVEs/rewrites, with code or --without-code."""
import sys

import _paths
from run_code_direct import main


if __name__ == "__main__":
    raise SystemExit(main([*sys.argv[1:], "--method", "metricwise"]))
