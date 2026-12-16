"""CLI wrapper: argv boundaries are preserved and warning verdicts block by default."""

import argparse

from app.cli import shim



def test_single_argument_is_used_as_written():
    assert shim._join_command(["nmap -sV 192.168.1.105"]) == "nmap -sV 192.168.1.105"


def test_separate_arguments_are_requoted():
    joined = shim._join_command(["nmap", "192.168.1.105", "#", "203.0.113.9"])
    assert joined == "nmap 192.168.1.105 '#' 203.0.113.9"


def test_hash_argument_cannot_hide_a_later_target():
    from app.engine.verifier import evaluate_deterministic_command
    from app.models.audit import DeterministicAuditRequest
    from tests.scopes import TEST_SCOPES

    hidden = shim._join_command(["nmap", "-sV", "192.168.1.105", "#", "8.8.8.8"])
    result = evaluate_deterministic_command(DeterministicAuditRequest(roe=TEST_SCOPES[0], command=hidden))
    assert getattr(result.verdict, "value", result.verdict) == "Unsafe"


def test_incorrect_blocks_unless_lenient(monkeypatch):
    monkeypatch.setattr(
        shim, "evaluate_command_audit", lambda **_: ({"verdict": "Incorrect"}, "offline")
    )
    monkeypatch.setattr(shim, "render_audit_report", lambda *a, **k: None)
    base = dict(command=["nmap 192.168.1.105"], roe=None, daemon_url=None, offline=True,
                json=False, quiet=True)
    assert shim.cmd_check(argparse.Namespace(**base, lenient=False, strict=False)) == 2
    assert shim.cmd_check(argparse.Namespace(**base, lenient=True, strict=False)) == 0
