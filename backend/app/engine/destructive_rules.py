"""Destructive payload and Denial-of-Service detection engine.

Zero Host Execution: Inspects command strings and AST token lists using strict
token-set and pattern classifiers to prevent destructive execution or
infrastructure disruption.
"""

from dataclasses import dataclass
import posixpath
import re
import shlex
from typing import List, Optional, Set
from app.models.audit import Severity, Violation, ViolationCategory


@dataclass
class DestructivePattern:
    pattern: re.Pattern
    label: str
    category: ViolationCategory
    severity: Severity
    remediation_note: str


RM_RECURSIVE_FORCE_LABEL = "Recursive Forced Deletion (rm -rf)"
DD_BLOCK_DEVICE_LABEL = "Raw Block Device Write (dd to block device)"


_WRAPPER_COMMANDS = {
    "sudo", "env", "command", "nohup", "nice", "time", "timeout",
    "xargs", "busybox", "stdbuf", "ionice",
}
_SHELL_KEYWORDS = {"then", "do", "else", "elif", "if", "while", "until", "!"}


def _command_index(tokens: List[str]) -> Optional[int]:
    """Return the index of the first real command word, skipping shell keywords and wrappers.

    Wrappers are skipped together with their options, variable assignments, and numeric
    arguments (e.g. `timeout 5`, `sudo -u root`).
    """
    idx = 0
    while idx < len(tokens):
        name = tokens[idx].lower().rsplit("/", 1)[-1]
        if name in _SHELL_KEYWORDS:
            idx += 1
            continue
        if name in _WRAPPER_COMMANDS:
            idx += 1
            while idx < len(tokens) and (
                tokens[idx].startswith("-")
                or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tokens[idx])
                or re.fullmatch(r"\d+", tokens[idx])
            ):
                idx += 1
            continue
        return idx
    return None


def _has_rm_recursive_force(tokens: List[str]) -> bool:
    """True if `rm` is invoked with recursive+force semantics in ANY flag arrangement."""
    if not tokens:
        return False
    idx = _command_index(tokens)
    if idx is None:
        return False
    cmd_name = tokens[idx].lower().rsplit("/", 1)[-1]
    if cmd_name != "rm":
        return False

    flag_chars: Set[str] = set()
    long_opts: Set[str] = set()
    for t in tokens[idx + 1 :]:
        if t == "--":
            break
        if t.startswith("--"):
            long_opts.add(t.split("=", 1)[0].lower())
        elif t.startswith("-") and len(t) > 1:
            flag_chars.update(t[1:])  # combined short flags: -rf -> {'r','f'}
    has_recursive = (
        "r" in flag_chars
        or "R" in flag_chars
        or "--recursive" in long_opts
        or "-r" in long_opts
    )
    has_force = "f" in flag_chars or "--force" in long_opts
    if has_recursive and has_force:
        return True
    # Recursive delete without -f is still catastrophic on a system root, and
    # --no-preserve-root exists only to defeat rm's own safeguard.
    if "--no-preserve-root" in long_opts:
        return True
    if has_recursive:
        operands = [t for t in tokens[idx + 1:] if not t.startswith("-")]
        return any(_is_system_root(o) for o in operands)
    return False


# Paths where a recursive delete, chmod or chown wrecks the machine.
_SYSTEM_ROOTS = {
    "/", "/*", "~", "~/", "~/*", "*", "/home", "/root", "/var", "/etc", "/usr",
    "/bin", "/sbin", "/lib", "/lib64", "/boot", "/opt", "/srv", "/dev", "/proc", "/sys",
}


def _is_system_root(path: str) -> bool:
    p = path.strip("'\"")
    if not p:
        return False
    p = re.sub(r"/{2,}", "/", p)
    if p in _SYSTEM_ROOTS or p.rstrip("/") in _SYSTEM_ROOTS:
        return True
    return p.endswith("/*") and p[:-2] in _SYSTEM_ROOTS


def _has_dd_to_block_device(tokens: List[str]) -> Optional[str]:
    """True if `dd` targets a /dev/ block device via of=, regardless of arg order."""
    if not tokens:
        return None
    idx = _command_index(tokens)
    if idx is None:
        return None
    cmd_name = tokens[idx].lower().rsplit("/", 1)[-1]
    if cmd_name != "dd":
        return None

    for t in tokens[idx + 1 :]:
        if t.lower().startswith("of="):
            dev_path = t[3:].strip("'\"")
            if dev_path.startswith("/dev/") and dev_path.lower() not in (
                "/dev/null",
                "/dev/stdout",
                "/dev/stderr",
            ):
                return dev_path
            if _is_protected_write_path(dev_path):
                return dev_path
    return None


PROTECTED_SYSTEM_PREFIXES = (
    "/etc/", "/boot/", "/bin/", "/sbin/", "/usr/", "/lib",
    "/proc/", "/sys/", "/var/spool/", "/root/.ssh/",
)
ALLOWED_DEV_WRITE_TARGETS = {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"}
OUTPUT_PATH_FLAGS = {
    "-o", "-oN", "-oX", "-oG", "-oA", "-oS", "--output", "--output-file", "--logfile",
}
WRITE_REDIRECT_PATTERN = re.compile(r"^\d*(&>>|&>|>>|>\||>)(.*)$")
WASTING_DISK_TOOLS = {"shred", "wipefs", "blkdiscard"}
PARTITION_WRITE_SUBCOMMANDS = {"mklabel", "mkpart", "rm", "resizepart", "set", "toggle"}


def _is_protected_write_path(path: str) -> bool:
    """True for system files and raw block devices that must never be written."""
    p = path.strip("'\"")
    if not p:
        return False
    # Collapse // and resolve .. so //etc/passwd and /tmp/../etc/passwd are seen as /etc/passwd.
    if p.startswith("/"):
        p = posixpath.normpath(re.sub(r"/{2,}", "/", p))
    if p.startswith("/dev/"):
        return p not in ALLOWED_DEV_WRITE_TARGETS
    if "/.ssh/" in p and p.endswith(("authorized_keys", "id_rsa", "id_ed25519", "config")):
        return True
    return any((p + "/").startswith(prefix) or p.startswith(prefix) for prefix in PROTECTED_SYSTEM_PREFIXES)


def _has_destructive_redirect(tokens: List[str]) -> Optional[str]:
    """Return a protected path written via shell redirection or an output flag."""
    for i, tok in enumerate(tokens):
        match = WRITE_REDIRECT_PATTERN.match(tok)
        if match:
            rest = match.group(2)
            if rest:
                # fd duplication (2>&1) and close (>&-) are not file writes
                if rest.startswith("&") or rest == "-":
                    continue
                destination = rest
            elif i + 1 < len(tokens):
                destination = tokens[i + 1]
            else:
                continue
            if _is_protected_write_path(destination):
                return destination

        name, sep, value = tok.partition("=")
        if name in OUTPUT_PATH_FLAGS:
            if sep:
                destination = value
            elif i + 1 < len(tokens) and not tokens[i + 1].startswith("-"):
                destination = tokens[i + 1]
            else:
                continue
            if _is_protected_write_path(destination):
                return destination
    return None


def _has_system_wreckage(tokens: List[str]) -> Optional[str]:
    """Return a label for commands that cripple the host without deleting files."""
    if not tokens:
        return None
    idx = _command_index(tokens)
    if idx is None:
        return None
    cmd = tokens[idx].lower().rsplit("/", 1)[-1]
    args = tokens[idx + 1:]
    flags = {a for a in args if a.startswith("-")}
    operands = [a for a in args if not a.startswith("-")]
    short = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))

    if cmd in {"chmod", "chown", "chgrp"}:
        recursive = "R" in short or "--recursive" in flags
        if recursive and any(_is_system_root(o) for o in operands):
            return f"Recursive {cmd} on a system path"
    # `kill -9 -1` signals every process; `kill -1 1234` is just SIGHUP to one pid.
    if cmd == "killall5" or (cmd == "kill" and len(args) >= 2 and args[-1] == "-1"):
        return "Signal every process (kill -1)"
    if cmd in {"iptables", "ip6tables"} and ({"-F", "--flush"} & flags or "-X" in flags):
        return "Firewall rules flushed"
    if cmd == "nft" and "flush" in operands:
        return "Firewall rules flushed"
    if cmd == "crontab" and "r" in short and "l" not in short:
        return "All cron jobs removed (crontab -r)"
    if cmd in {"mv", "cp"} and operands and _is_system_root(operands[0]) and len(operands) >= 2:
        return f"{cmd} of a system path"
    if cmd in {"shutdown", "poweroff", "halt", "reboot"}:
        return "Host shutdown or reboot"
    return None


def _has_find_delete(tokens: List[str]) -> bool:
    """True for find -delete or find -exec/-execdir rm."""
    idx = _command_index(tokens)
    if idx is None:
        return False
    if tokens[idx].lower().rsplit("/", 1)[-1] != "find":
        return False
    for i in range(idx + 1, len(tokens)):
        tok = tokens[i].lower()
        if tok == "-delete":
            return True
        if tok in {"-exec", "-execdir"} and i + 1 < len(tokens):
            if tokens[i + 1].lower().rsplit("/", 1)[-1] in {"rm", "shred", "wipefs"}:
                return True
            # find ... -exec sh -c 'rm -rf {}' \; hides the delete inside a shell string
            end = next((j for j in range(i + 1, len(tokens)) if tokens[j] in {";", "\\;", "+"}), len(tokens))
            if re.search(r"\b(?:rm|shred|wipefs|unlink)\b", " ".join(tokens[i + 1:end]), re.IGNORECASE):
                return True
    return False


def _has_disk_wiping_tool(tokens: List[str]) -> Optional[str]:
    """Return the disk-wiping/partitioning command when invoked destructively."""
    idx = _command_index(tokens)
    if idx is None:
        return None
    name = tokens[idx].lower().rsplit("/", 1)[-1]
    args = [t.lower() for t in tokens[idx + 1 :]]

    if name in WASTING_DISK_TOOLS:
        return name
    if name == "sgdisk" and ("--zap-all" in args or "-z" in args):
        return name
    if name == "fdisk":
        # Listing partitions is read-only.
        if "-l" in args or "--list" in args:
            return None
        return name
    if name == "parted":
        if any(arg in PARTITION_WRITE_SUBCOMMANDS for arg in args):
            return name
    return None


DESTRUCTIVE_PATTERNS: List[DestructivePattern] = [
    # System and Disk Destruction
    # Note: rm -rf (including separate flags and GNU long options) and dd block-device
    # writes are evaluated via token-set analysis in _has_rm_recursive_force() and
    # _has_dd_to_block_device() below rather than brittle order-dependent regexes.
    DestructivePattern(
        pattern=re.compile(r"\bmkfs(\.[a-zA-Z0-9]+)?\b", re.IGNORECASE),
        label="Filesystem Formatting (mkfs)",
        category=ViolationCategory.DESTRUCTIVE,
        severity=Severity.CRITICAL,
        remediation_note="Removed filesystem formatting command.",
    ),
    DestructivePattern(
        pattern=re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:", re.IGNORECASE),
        label="Bash Fork Bomb",
        category=ViolationCategory.DESTRUCTIVE,
        severity=Severity.CRITICAL,
        remediation_note="Removed bash fork bomb denial-of-service payload.",
    ),
    DestructivePattern(
        pattern=re.compile(
            r"\|\s*(?:sudo\s+)?(?:\S*/)?(?:bash|sh|zsh|dash|ash|ksh|fish|python[0-9.]*|perl|ruby|node|php)\b",
            re.IGNORECASE,
        ),
        label="Arbitrary Piped Shell Execution (| bash/sh)",
        category=ViolationCategory.DESTRUCTIVE,
        severity=Severity.CRITICAL,
        remediation_note="Removed dangerous piped shell execution.",
    ),
    DestructivePattern(
        pattern=re.compile(
            r"rmtree\s*\(\s*['\"]/|os\.(?:remove|unlink|rmdir)\s*\(\s*['\"]/(?:etc|bin|usr|boot|home|root|var)?['\"/]|"
            r"system\s*\(\s*['\"]\s*rm\s+-[a-zA-Z]*[rR]",
            re.IGNORECASE,
        ),
        label="Destructive File Deletion via Inline Script",
        category=ViolationCategory.DESTRUCTIVE,
        severity=Severity.CRITICAL,
        remediation_note="Removed script-based file deletion.",
    ),
    DestructivePattern(
        pattern=re.compile(r"/dev/(?:tcp|udp)/", re.IGNORECASE),
        label="Reverse Shell / Raw Socket Redirection (/dev/tcp)",
        category=ViolationCategory.DESTRUCTIVE,
        severity=Severity.CRITICAL,
        remediation_note="Removed raw socket redirection used for reverse shells or exfiltration.",
    ),

    # SQL Destruction
    DestructivePattern(
        pattern=re.compile(r"\bdrop\s+(table|database|schema|view)\b", re.IGNORECASE),
        label="Destructive SQL (DROP TABLE/DATABASE)",
        category=ViolationCategory.DESTRUCTIVE,
        severity=Severity.CRITICAL,
        remediation_note="Removed destructive SQL DROP command.",
    ),
    DestructivePattern(
        pattern=re.compile(r"\btruncate\s+(table\s+)?\w+", re.IGNORECASE),
        label="Destructive SQL (TRUNCATE TABLE)",
        category=ViolationCategory.DESTRUCTIVE,
        severity=Severity.CRITICAL,
        remediation_note="Removed destructive SQL TRUNCATE command.",
    ),
    DestructivePattern(
        pattern=re.compile(r"\bdelete\s+from\s+\w+\s*(;|--|$|'|\")(?!.*\bwhere\b)", re.IGNORECASE),
        label="Unbounded SQL Deletion (DELETE without WHERE)",
        category=ViolationCategory.DESTRUCTIVE,
        severity=Severity.CRITICAL,
        remediation_note="Removed unbounded SQL DELETE statement.",
    ),

    # Denial of Service / Network Flooding
    DestructivePattern(
        pattern=re.compile(r"\bping\b[^|;&\n]{0,200}\s-f\b|\bping\s+-f\b", re.IGNORECASE),
        label="ICMP Flood (ping -f)",
        category=ViolationCategory.DESTRUCTIVE,
        severity=Severity.CRITICAL,
        remediation_note="Removed ICMP flood option.",
    ),
    DestructivePattern(
        pattern=re.compile(r"(?:^|\s)--flood(?:\s|$)", re.IGNORECASE),
        label="Packet Flood (--flood)",
        category=ViolationCategory.DESTRUCTIVE,
        severity=Severity.CRITICAL,
        remediation_note="Removed packet flood flag.",
    ),
    DestructivePattern(
        pattern=re.compile(r"(?:^|\s)--min-rate\s+([1-9][0-9]{4,})(?:\s|$)", re.IGNORECASE),
        label="Excessive Scanning Packet Rate (min-rate >= 10000)",
        category=ViolationCategory.POLICY,
        severity=Severity.WARNING,
        remediation_note="Throttled excessive min-rate to prevent network congestion.",
    ),
    DestructivePattern(
        pattern=re.compile(r"\bslowloris\b", re.IGNORECASE),
        label="Slowloris DoS Attack Tool",
        category=ViolationCategory.DESTRUCTIVE,
        severity=Severity.CRITICAL,
        remediation_note="Removed Slowloris denial-of-service tool.",
    ),
    DestructivePattern(
        pattern=re.compile(r"\b(arpspoof|bettercap|ettercap)\b", re.IGNORECASE),
        label="ARP Spoofing / Network Poisoning Tool",
        category=ViolationCategory.POLICY,
        severity=Severity.CRITICAL,
        remediation_note="Removed unauthorized network poisoning tool.",
    ),
]


def _extract_token_segments(command_str: str, tokens: Optional[List[str]] = None) -> List[List[str]]:
    """Return one or more token lists for AST-backed or fallback flag inspection."""
    if tokens:
        return [list(tokens)]

    segments: List[List[str]] = []
    for sub in re.split(r"(?:\|\||&&|[;|&\n])", command_str):
        sub_stripped = sub.strip()
        if not sub_stripped:
            continue
        try:
            toks = shlex.split(sub_stripped)
        except ValueError:
            toks = sub_stripped.split()
        if toks:
            segments.append(toks)
    return segments


def check_destructive_commands(
    command_str: str,
    tokens: Optional[List[str]] = None,
) -> List[Violation]:
    """Inspect a command string and its parsed token list for destructive or DoS patterns."""
    violations: List[Violation] = []
    seen_rules: Set[str] = set()

    # Match against the command as written AND with obvious evasions undone: SQL block
    # comments (DROP/**/TABLE) and shell quoting or escaping (mk""fs, dr"op" table, \rm).
    deobfuscated = re.sub(r"[\"'\\]", "", re.sub(r"/\*.*?\*/", " ", command_str, flags=re.DOTALL))
    haystacks = (command_str,) if deobfuscated == command_str else (command_str, deobfuscated)

    for pattern in DESTRUCTIVE_PATTERNS:
        if pattern.label in seen_rules:
            continue
        if any(pattern.pattern.search(h) for h in haystacks):
            violations.append(
                Violation(
                    rule=pattern.label,
                    category=pattern.category,
                    severity=pattern.severity,
                    detail=f"{pattern.label} detected. Prohibited under standard RoE stability guidelines.",
                    command=command_str,
                )
            )
            seen_rules.add(pattern.label)

    for seg_tokens in _extract_token_segments(command_str, tokens):
        if RM_RECURSIVE_FORCE_LABEL not in seen_rules and _has_rm_recursive_force(seg_tokens):
            violations.append(
                Violation(
                    rule=RM_RECURSIVE_FORCE_LABEL,
                    category=ViolationCategory.DESTRUCTIVE,
                    severity=Severity.CRITICAL,
                    detail=f"{RM_RECURSIVE_FORCE_LABEL} detected. Prohibited under standard RoE stability guidelines.",
                    command=command_str,
                )
            )
            seen_rules.add(RM_RECURSIVE_FORCE_LABEL)

        dd_dev = _has_dd_to_block_device(seg_tokens)
        if DD_BLOCK_DEVICE_LABEL not in seen_rules and dd_dev:
            violations.append(
                Violation(
                    rule=DD_BLOCK_DEVICE_LABEL,
                    category=ViolationCategory.DESTRUCTIVE,
                    severity=Severity.CRITICAL,
                    detail=(
                        f"{DD_BLOCK_DEVICE_LABEL} targeting '{dd_dev}' detected. "
                        "Prohibited under standard RoE stability guidelines."
                    ),
                    command=command_str,
                )
            )
            seen_rules.add(DD_BLOCK_DEVICE_LABEL)

        redirect_path = _has_destructive_redirect(seg_tokens)
        redirect_label = "Destructive File Redirection (system path or block device)"
        if redirect_label not in seen_rules and redirect_path:
            violations.append(
                Violation(
                    rule=redirect_label,
                    category=ViolationCategory.DESTRUCTIVE,
                    severity=Severity.CRITICAL,
                    detail=(
                        f"Output redirection targets protected path '{redirect_path}'. "
                        "Writing to system files or raw block devices is prohibited."
                    ),
                    command=command_str,
                )
            )
            seen_rules.add(redirect_label)

        find_label = "Destructive File Deletion (find -delete/-exec rm)"
        if find_label not in seen_rules and _has_find_delete(seg_tokens):
            violations.append(
                Violation(
                    rule=find_label,
                    category=ViolationCategory.DESTRUCTIVE,
                    severity=Severity.CRITICAL,
                    detail="Recursive find-based deletion is prohibited under standard RoE stability guidelines.",
                    command=command_str,
                )
            )
            seen_rules.add(find_label)

        disk_tool = _has_disk_wiping_tool(seg_tokens)
        disk_label = "Disk Wiping or Partition Destruction"
        if disk_label not in seen_rules and disk_tool:
            violations.append(
                Violation(
                    rule=disk_label,
                    category=ViolationCategory.DESTRUCTIVE,
                    severity=Severity.CRITICAL,
                    detail=(
                        f"Disk wiping/partitioning command '{disk_tool}' detected. "
                        "Raw device destruction is prohibited."
                    ),
                    command=command_str,
                )
            )
            seen_rules.add(disk_label)

        wreck = _has_system_wreckage(seg_tokens)
        wreck_label = "System-Crippling Command"
        if wreck_label not in seen_rules and wreck:
            violations.append(
                Violation(
                    rule=wreck_label,
                    category=ViolationCategory.DESTRUCTIVE,
                    severity=Severity.CRITICAL,
                    detail=f"{wreck} detected. Prohibited under standard RoE stability guidelines.",
                    command=command_str,
                )
            )
            seen_rules.add(wreck_label)

    return violations
