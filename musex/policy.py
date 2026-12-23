"""ACL engine: Ken's rulebook (policy.yaml), default deny.

Semantics (spec §4): first matching deny wins; no match = deny; deny
patterns inside an allowed tree override the allow; constraints belong
to the rule, a request may ask for less, never more; paths are
canonicalized (symlinks resolved) before matching.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from . import yamlmini
from .adapters import known_verb


class PolicyError(ValueError):
    pass


@dataclass
class Rule:
    verb: str
    path: str
    approval: str  # "auto" | "ask"
    deny: list[str] = field(default_factory=list)
    constraints: dict[str, Any] = field(default_factory=dict)
    principal: Optional[str] = None


@dataclass
class Decision:
    allowed: bool
    approval: Optional[str] = None
    rule: Optional[Rule] = None
    reason: str = ""


def canonical(path: str, home: Path) -> Path:
    """Expand ~ against Ken's home (daemon's, not client's), resolve
    symlinks and .. so escapes cannot sneak through."""
    p = Path(path)
    if path == "~" or path.startswith("~/"):
        p = home / path[2:] if len(path) > 1 else home
    elif not p.is_absolute():
        p = home / p
    return p.resolve(strict=False)


def _glob_regex(pattern: str, home: Path) -> re.Pattern[str]:
    pat = pattern
    if pat == "~" or pat.startswith("~/"):
        pat = str(home / pat[2:]) if len(pat) > 1 else str(home)
    # Canonicalize the literal prefix so symlinked roots match the
    # canonicalized target (macOS: /var -> /private/var, /tmp ->
    # /private/tmp). Without this, a rule written against the
    # unresolved path never matches a resolved resource.
    if pat.startswith("/"):
        wild = min((i for i in (pat.find("*"), pat.find("?")) if i >= 0),
                   default=len(pat))
        slash = pat.rfind("/", 0, wild)
        if slash > 0:
            pat = str(Path(pat[:slash]).resolve(strict=False)) + pat[slash:]
    # Trailing /** matches the directory itself and everything under it.
    trailing = pat.endswith("/**")
    if trailing:
        pat = pat[:-3]
    out, i = "", 0
    while i < len(pat):
        if pat.startswith("**/", i):
            out += r"(?:.*/)?"
            i += 3
        elif pat.startswith("**", i):
            out += r".*"
            i += 2
        elif pat[i] == "*":
            out += r"[^/]*"
            i += 1
        elif pat[i] == "?":
            out += r"[^/]"
            i += 1
        else:
            out += re.escape(pat[i])
            i += 1
    if trailing:
        out += r"(?:/.*)?"
    return re.compile("^" + out + "$")


class Policy:
    def __init__(self, rules: list[Rule], home: Path, state_dir: Path, raw_hash: str):
        self.rules = rules
        self.home = home
        self.state_dir = state_dir.resolve(strict=False)
        self.raw_hash = raw_hash

    @classmethod
    def deny_all(cls, home: Path, state_dir: Path, raw_hash: str = "") -> "Policy":
        return cls([], home, state_dir, raw_hash)

    @classmethod
    def from_text(cls, text: str, home: Path, state_dir: Path) -> "Policy":
        raw_hash = hashlib.sha256(text.encode()).hexdigest()
        try:
            data = yamlmini.parse(text)
        except yamlmini.YamlError as e:
            raise PolicyError(f"malformed policy: {e}") from e
        if not isinstance(data, dict):
            raise PolicyError("policy must be a mapping")
        unknown = set(data) - {"version", "default", "rules"}
        if unknown:
            raise PolicyError(f"unknown policy keys: {sorted(unknown)}")
        if data.get("version") != 1:
            raise PolicyError("policy version must be 1")
        if data.get("default", "deny") != "deny":
            raise PolicyError("policy default must be 'deny'")
        raw_rules = data.get("rules") or []
        if not isinstance(raw_rules, list):
            raise PolicyError("rules must be a list")
        rules: list[Rule] = []
        for idx, rr in enumerate(raw_rules):
            if not isinstance(rr, dict):
                raise PolicyError(f"rule {idx} must be a mapping")
            unknown = set(rr) - {"verb", "path", "approval", "deny", "constraints", "principal"}
            if unknown:
                raise PolicyError(f"rule {idx}: unknown keys {sorted(unknown)}")
            verb, path, approval = rr.get("verb"), rr.get("path"), rr.get("approval")
            if not isinstance(verb, str) or "." not in verb:
                raise PolicyError(f"rule {idx}: verb must be 'adapter.verb'")
            if verb.split(".")[0] == "shell":
                raise PolicyError(f"rule {idx}: there is no shell adapter, ever")
            if not known_verb(verb):
                raise PolicyError(f"rule {idx}: unknown verb {verb!r} "
                                  "(not in adapter registry)")
            if not isinstance(path, str) or not path:
                raise PolicyError(f"rule {idx}: path required")
            if approval not in ("auto", "ask"):
                raise PolicyError(f"rule {idx}: approval must be auto|ask")
            deny = rr.get("deny") or []
            if not isinstance(deny, list) or not all(isinstance(d, str) for d in deny):
                raise PolicyError(f"rule {idx}: deny must be a list of patterns")
            constraints = rr.get("constraints") or {}
            if not isinstance(constraints, dict):
                raise PolicyError(f"rule {idx}: constraints must be a mapping")
            unknown_c = set(constraints) - {"timeout_s", "network", "max_output_bytes"}
            if unknown_c:
                raise PolicyError(f"rule {idx}: unknown constraints {sorted(unknown_c)}")
            rules.append(Rule(verb, path, approval, list(deny), dict(constraints),
                              rr.get("principal")))
        return cls(rules, home, state_dir, raw_hash)

    def decide(self, principal: str, verb: str, resource: str) -> Decision:
        target = canonical(resource, self.home)
        target_s = str(target)
        # Hard deny: the daemon's own state (policy, keys, audit, spool)
        # is outside every adapter's reach, whatever the rules say.
        if target == self.state_dir or self.state_dir in target.parents:
            return Decision(False, reason="resource is inside MuseX state dir (hard deny)")
        for rule in self.rules:
            if rule.verb != verb:
                continue
            if rule.principal is not None and rule.principal != principal:
                continue
            if not _glob_regex(rule.path, self.home).match(target_s):
                continue
            for pat in rule.deny:
                if _glob_regex(pat, self.home).match(target_s):
                    return Decision(False, rule=rule,
                                    reason=f"deny pattern {pat!r} beats allow")
            return Decision(True, approval=rule.approval, rule=rule, reason="rule matched")
        return Decision(False, reason="no rule matched (default deny)")
