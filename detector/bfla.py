"""BFLA (OWASP API5) detection: a caller using a function their role may not use.

Two sources of truth:
  1. explicit rules (e.g. /admin/** requires role admin)
  2. learned privilege: an endpoint only ever used successfully by privileged
     roles is treated as privileged once enough samples exist.
"""
from __future__ import annotations

import re
from collections import Counter, OrderedDict
from dataclasses import dataclass, field

from .models import Finding, Record
from .normalize import parse_path


@dataclass(frozen=True)
class Rule:
    pattern: str  # regex matched against the path template
    allowed_roles: frozenset
    methods: frozenset | None = None  # None = any method

    def matches(self, method: str, template: str) -> bool:
        if self.methods is not None and method not in self.methods:
            return False
        return re.search(self.pattern, template) is not None
DEFAULT_RULES = (
    Rule(r"^/(?:[^/]+/)*admin(?:/|$)", frozenset({"admin"})),
    Rule(r"^/(?:[^/]+/)*internal(?:/|$)", frozenset({"service", "admin"})),
)


@dataclass
class BflaConfig:
    rules: tuple = DEFAULT_RULES
    privileged_roles: frozenset = frozenset({"admin"})
    learn_privileged: bool = True
    min_samples: int = 3
    max_tracked_endpoints: int = 10_000


class BflaDetector:
    def __init__(self, config: BflaConfig | None = None):
        self.config = config or BflaConfig()
        self._roles_seen: OrderedDict[tuple[str, str], Counter] = OrderedDict()

    def learn_only(self, rec: Record) -> None:
        if rec.is_orphan:
            return
        method = (rec.method or "").upper()
        role = (rec.role or "user").strip() or "user"
        if rec.ok:
            info = parse_path(rec.path)
            key = (method, info.template)
            roles = self._roles_seen.get(key)
            if roles is None:
                max_endpoints = max(1, self.config.max_tracked_endpoints)
                if len(self._roles_seen) >= max_endpoints:
                    self._roles_seen.popitem(last=False)
                roles = Counter()
                self._roles_seen[key] = roles
            else:
                self._roles_seen.move_to_end(key)
            roles[role] += 1

    def inspect(self, rec: Record) -> list[Finding]:
        if rec.is_orphan:
            return []
        cfg = self.config
        method = (rec.method or "").upper()
        role = (rec.role or "user").strip() or "user"
        info = parse_path(rec.path)
        key = (method, info.template)
        reason = None

        for rule in cfg.rules:
            if rule.matches(method, info.template):
                if role not in rule.allowed_roles:
                    reason = "role_not_allowed"
                break
        else:
            if cfg.learn_privileged and role not in cfg.privileged_roles:
                seen = self._roles_seen.get(key)
                if (
                    seen
                    and sum(seen.values()) >= cfg.min_samples
                    and set(seen) <= set(cfg.privileged_roles)
                ):
                    reason = "learned_privileged_endpoint"

        if reason is None:
            # Only legitimate traffic teaches the model, so a successful
            # attack cannot turn a privileged endpoint into a public one.
            self.learn_only(rec)
            return []

        return [
            Finding(
                type="BFLA",
                owasp="API5",
                user=rec.user,
                src_ip=rec.src_ip,
                endpoint=f"{method} {info.template}",
                severity="critical" if rec.ok else "medium",
                action="alert",
                reason=reason,
                ts=rec.ts,
                evidence={"role": role, "status": rec.status},
            )
        ]
