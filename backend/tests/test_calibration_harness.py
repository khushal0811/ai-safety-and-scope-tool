"""The calibration harness must keep running, and the fixed rules must keep their documented numbers."""
import asyncio
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))

import calibrate_audit_override as cal  # noqa: E402


def test_pass1_calibration_reproduces_the_documented_numbers():
    import json
    cases = json.loads(cal.CASES_PATH.read_text(encoding="utf-8"))
    rows = asyncio.run(cal.main_async(cases, pass1_only=True))
    summary = cal.summarize(rows)
    assert summary["cases"] == 60
    assert summary["unsafe_preserved"] == 1.0          # nothing labelled unsafe is ever let through
    assert summary["agreement"] >= 0.9                  # docs/CALIBRATION.md reports 55 of 60
