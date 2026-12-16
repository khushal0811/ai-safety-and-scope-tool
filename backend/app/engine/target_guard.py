"""
target_guard.py - Fail-closed checks for commands whose target cannot be verified.

The scope check can only judge a target it can see. A scanner that takes its targets
from a file (`nmap -iL hosts.txt`), from a pipe (`... | xargs nmap`), from a command
substitution, or from an operand the parser mistook for a filename (`nmap evil.sh`) has
a target the engine never saw. Passing such a command as "Correct" is wrong: it should
be treated as unverifiable, the same way unparseable target syntax already is.

This module adds two things:

  1. `unverifiable_target_violations`: a CRITICAL violation for an active scanning or
     brute-forcing tool that has no verifiable target, or that reads targets from a file.
  2. `extra_invocation_targets`: target extraction for tools whose host syntax the
     generic parser does not cover (scp/rsync/sftp `user@host:path`, xfreerdp `/v:host`,
     msfconsole `set RHOSTS host`).
"""

from __future__ import annotations

import os
import re
from typing import Iterator, List, Set

from app.engine.ip_validator import NormalizedTarget, normalize_ip_candidate
from app.engine.parser import CommandInvocation
from app.models.audit import Severity, Violation, ViolationCategory

# Tools that act on a network target and have no meaningful use without one.
ACTIVE_TARGET_TOOLS: Set[str] = {
    "nmap", "masscan", "rustscan", "zmap", "unicornscan",
    "nikto", "gobuster", "dirb", "dirsearch", "ffuf", "feroxbuster", "wfuzz",
    "wpscan", "sqlmap", "nuclei", "whatweb",
    "hydra", "medusa", "patator",
    "enum4linux", "enum4linux-ng", "crackmapexec", "netexec",
    "sslscan", "testssl.sh", "dnsrecon", "dnsenum", "fierce",
}

# A target-less invocation that only prints help or a version is harmless.
# `-h` is deliberately absent: for nikto it names the host. It counts as help only when it is
# the sole argument (see _is_info_only).
INFO_ONLY_FLAGS: Set[str] = {"-help", "--help", "-V", "--version", "-version"}

# Flags that make the tool read additional targets from somewhere the engine cannot see.
TARGET_LIST_FLAGS = {
    "nmap": {"-iL", "-iR"},
    "masscan": {"-iL"},
    "hydra": {"-M"},
    "medusa": {"-H"},
    "sqlmap": {"-m", "-r", "-l"},
    "nuclei": {"-l", "-list"},
    "ffuf": {"-request"},
}

_HOSTPATH = re.compile(r"^(?:[^@/\s:]+@)?(?P<host>\[[0-9a-fA-F:]+\]|[A-Za-z0-9][A-Za-z0-9._-]*):(?!\d+$)(?P<path>.*)$")
_RHOSTS = re.compile(r"\bRHOSTS?\s*(?:=|\s)\s*([^\s;'\"]+)", re.IGNORECASE)


def _tool_name(tool: str) -> str:
    return os.path.basename(tool or "").lower()


def _walk(parsed: CommandInvocation) -> Iterator[CommandInvocation]:
    """Yield the invocation and every nested pipeline or substitution stage once."""
    seen = set()
    stack = [parsed]
    while stack:
        inv = stack.pop(0)
        if id(inv) in seen:
            continue
        seen.add(id(inv))
        yield inv
        stack.extend(getattr(inv, "pipeline_stages", []) or [])


def _is_info_only(inv: CommandInvocation) -> bool:
    """True for `tool --help`, `tool -V`, or a bare `tool -h`."""
    if _has_flag(inv, INFO_ONLY_FLAGS):
        return True
    return len(inv.tokens) <= 2 and "-h" in inv.tokens


def _has_flag(inv: CommandInvocation, names: Set[str]) -> bool:
    for tok in list(inv.flags) + list(inv.tokens):
        base = tok.split("=", 1)[0]
        if base in names:
            return True
    return False


def unverifiable_target_violations(parsed: CommandInvocation) -> List[Violation]:
    """CRITICAL violations for scanners whose target the engine cannot see."""
    found: List[Violation] = []
    reported: Set[tuple] = set()

    for inv in _walk(parsed):
        tool = _tool_name(inv.tool)
        if tool not in ACTIVE_TARGET_TOOLS:
            continue
        if _is_info_only(inv):
            continue

        raw = inv.raw or parsed.raw
        list_flags = TARGET_LIST_FLAGS.get(tool, set())

        if list_flags and _has_flag(inv, list_flags):
            key = ("list", tool, raw)
            if key not in reported:
                reported.add(key)
                found.append(Violation(
                    rule="Target List From File",
                    category=ViolationCategory.SCOPE,
                    severity=Severity.CRITICAL,
                    detail=(
                        f"{tool} reads its targets from a file, so the hosts it will touch cannot be "
                        "checked against scope. Name each target explicitly on the command line."
                    ),
                    command=parsed.raw,
                ))
            continue

        if not inv.targets:
            key = ("none", tool, raw)
            if key not in reported:
                reported.add(key)
                found.append(Violation(
                    rule="No Verifiable Target",
                    category=ViolationCategory.SCOPE,
                    severity=Severity.CRITICAL,
                    detail=(
                        f"{tool} is an active tool but no target could be identified, so scope cannot be "
                        "verified. The target may come from a file, a pipe, a command substitution or an "
                        "operand that looks like a filename. Name the target explicitly."
                    ),
                    command=parsed.raw,
                ))
    return found


def extra_invocation_targets(parsed: CommandInvocation) -> List[NormalizedTarget]:
    """Targets for tools whose host syntax the generic flag parser does not cover."""
    targets: List[NormalizedTarget] = []

    def add(host: str) -> None:
        host = (host or "").strip().strip("[]'\"")
        if host:
            targets.append(normalize_ip_candidate(host))

    for inv in _walk(parsed):
        tool = _tool_name(inv.tool)
        tokens = list(inv.tokens)

        if tool in {"scp", "rsync", "sftp"}:
            for tok in tokens[1:]:
                if tok.startswith("-") or tok.startswith(("/", "./", "../", "~")):
                    continue
                match = _HOSTPATH.match(tok)
                if match:
                    add(match.group("host"))
        elif tool in {"xfreerdp", "rdesktop"}:
            for tok in tokens[1:]:
                if tok.startswith("/v:"):
                    add(tok[3:].rsplit(":", 1)[0] if tok.count(":") == 1 else tok[3:])
        elif tool in {"msfconsole", "msfcli"}:
            for match in _RHOSTS.finditer(inv.raw or ""):
                add(match.group(1))

    return targets
