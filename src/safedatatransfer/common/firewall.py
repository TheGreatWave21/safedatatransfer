"""Read-only check: would Windows Firewall silently drop connections to this program?

When someone once clicks "deny" (or closes) the Windows Firewall prompt for Python or
sdt.exe, Windows stores BLOCK rules for that program and never asks again. A receiver then
waits while every connection is dropped, and the sender just times out. This module finds
such rules so sdt can say so up front.

It only READS the rules (from the registry, where Windows keeps them as plain text: no
admin rights, no external programs, same on every Windows language) and changes nothing.
Removing a rule needs admin rights, so that is left to the user.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass

_RULE_KEYS = (
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
    r"SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules",  # group policy
)
TCP = "6"


@dataclass(frozen=True)
class BlockRule:
    name: str
    program: str
    profiles: tuple[str, ...]  # ("Public",) etc.; ("Domain", "Private", "Public") = all


def parse_rule(text: str) -> dict[str, list[str]]:
    """'v2.10|Action=Block|Dir=In|App=C:\\x.exe|...' -> {'Action': ['Block'], ...}."""
    fields: dict[str, list[str]] = {}
    for part in text.split("|"):
        key, sep, value = part.partition("=")
        if sep:
            fields.setdefault(key, []).append(value)
    return fields


def _norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(os.path.expandvars(path)))


def our_programs() -> set[str]:
    """Executables whose rules apply to sdt's listening socket. In a venv, the process
    that really listens is the base interpreter, which is what Windows prompts about."""
    progs = {sys.executable, getattr(sys, "_base_executable", "") or ""}
    return {_norm(p) for p in progs if p}


def blocking(fields: dict[str, list[str]], programs: set[str], port: int,
             profile: str | None) -> BlockRule | None:
    """The rule as a BlockRule if it blocks incoming TCP on `port` for one of `programs`
    (on `profile`, or on any profile if None), else None."""
    first = {k: v[0] for k, v in fields.items()}
    if (first.get("Action") != "Block" or first.get("Dir") != "In"
            or first.get("Active", "TRUE").upper() != "TRUE"):
        return None
    if first.get("Protocol", TCP) != TCP:  # e.g. a UDP-only rule leaves TCP alone
        return None
    app = first.get("App")
    if not app or _norm(app) not in programs:
        return None  # rules for every program are admin policy, not a denied prompt
    ports = fields.get("LPort")
    if ports and not any(_port_matches(p, port) for p in ports):
        return None
    if any(k in fields for k in ("RA4", "RA6", "LA4", "LA6")):
        return None  # limited to certain addresses: not what a denied prompt creates
    profiles = tuple(fields.get("Profile") or ("Domain", "Private", "Public"))
    if profile is not None and profile not in profiles:
        return None
    return BlockRule(first.get("Name", "?"), app, profiles)


def _port_matches(spec: str, port: int) -> bool:
    lo, _, hi = spec.partition("-")
    try:
        return int(lo) <= port <= int(hi or lo)
    except ValueError:
        return False


def find_block_rules(port: int, profile: str | None = None) -> list[BlockRule]:
    """Windows Firewall rules that would drop incoming connections to sdt on `port`.
    Empty on other systems, or if the rules cannot be read (then nothing is claimed)."""
    if sys.platform != "win32":
        return []
    import winreg

    programs = our_programs()
    found: list[BlockRule] = []
    for key_path in _RULE_KEYS:
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path)
        except OSError:
            continue
        with key:
            i = 0
            while True:
                try:
                    _name, value, _type = winreg.EnumValue(key, i)
                except OSError:
                    break
                i += 1
                if isinstance(value, str):
                    rule = blocking(parse_rule(value), programs, port, profile)
                    if rule and rule not in found:
                        found.append(rule)
    return found


def explain(rules: list[BlockRule], where: str) -> str:
    """Message for the user: what is blocked and how to undo it (needs admin)."""
    prog = rules[0].program
    profiles = sorted({p for r in rules for p in r.profiles})
    return (
        f"Windows Firewall blocks incoming connections to {prog} on {'/'.join(profiles)} "
        f"networks ({where}), so the sender could never connect. Windows stored this when "
        "its firewall question was once answered with \"deny\", and does not ask again.\n"
        "To fix it (needs administrator rights): Windows Security > Firewall & network "
        "protection > Allow an app through firewall > Change settings > find "
        f"{os.path.basename(prog)} and tick {'/'.join(profiles)}. "
        "Or delete the blocking rule in \"Windows Defender Firewall with Advanced "
        "Security\" > Inbound Rules (Action: Block)."
    )
