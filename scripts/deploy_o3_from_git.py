#!/usr/bin/env python3
"""Temporary bridge from the pre-restructure deployment runner path.

Production releases before c2f585a look for this exact file before they can
handoff to a candidate. Execute the canonical runner in-place so parent PID,
arguments, exit status, and the authenticated handoff environment are
preserved. Remove this bridge after every deployment host runs the ops/ unit.
"""
from pathlib import Path
import runpy


RUNNER = Path(__file__).resolve().parents[1] / "ops/scripts/deploy_o3_from_git.py"
if not RUNNER.is_file():
    raise SystemExit(f"canonical deployment runner is missing: {RUNNER}")
runpy.run_path(str(RUNNER), run_name="__main__")
