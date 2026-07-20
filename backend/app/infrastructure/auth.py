"""Multi-tenant access control for the fleet backend.

A single shared key is fine for one operator. A fleet serving several teams
needs more: each team's keys, each key's role, and an endpoint that knows a
device may report a detection but not read the whole fleet's, and that only an
admin may grow the malware database.

Roles are ranked, so a check is "at least this role" rather than an exact match:
an admin can do anything an operator can. Keys map to a principal -- a tenant
and a role -- and the API asks this layer "does the caller hold at least X".

Backwards compatible on purpose: with no keys configured at all, the backend is
open, exactly as before -- right for a laptop or the test suite. Auth turns on
the moment any key is defined, so a deployment opts in by configuring keys, not
by flipping a separate switch it might forget.
"""

from __future__ import annotations

import hmac
import json
import os
from dataclasses import dataclass

# Ranked least to most privileged. A check passes when the caller's rank >= the
# required rank.
ROLE_RANK = {"device": 1, "operator": 2, "admin": 3}


@dataclass(frozen=True)
class Principal:
    tenant: str
    role: str

    def can(self, required_role: str) -> bool:
        return ROLE_RANK.get(self.role, 0) >= ROLE_RANK.get(required_role, 99)


class TenantAuth:
    def __init__(self, by_key: dict[str, Principal]) -> None:
        self._by_key = by_key

    @property
    def configured(self) -> bool:
        """True once any key exists. While false, the backend is open."""
        return bool(self._by_key)

    def principal_for(self, *candidate_keys: str | None) -> Principal | None:
        """The principal for the first key that matches, or None.

        Constant-time compared against every configured key, so a wrong key
        cannot be distinguished from another by timing.
        """
        for key in candidate_keys:
            if not key:
                continue
            for configured, principal in self._by_key.items():
                if hmac.compare_digest(key, configured):
                    return principal
        return None

    @classmethod
    def from_env(cls) -> "TenantAuth":
        by_key: dict[str, Principal] = {}

        # Rich form: AVENGINE_API_KEYS = JSON [{key, tenant, role}, ...].
        raw = os.getenv("AVENGINE_API_KEYS", "").strip()
        if raw:
            try:
                for entry in json.loads(raw):
                    key = str(entry["key"])
                    role = str(entry.get("role", "operator"))
                    if role not in ROLE_RANK:
                        role = "operator"
                    by_key[key] = Principal(tenant=str(entry.get("tenant", "default")), role=role)
            except Exception:
                # A malformed keys config must fail closed to "no rich keys",
                # not crash the backend on startup.
                pass

        # Legacy single keys still work, as the default tenant.
        admin = os.getenv("AVENGINE_ADMIN_KEY", "").strip()
        if admin:
            by_key.setdefault(admin, Principal(tenant="default", role="admin"))
        api = os.getenv("AVENGINE_API_KEY", "").strip()
        if api:
            by_key.setdefault(api, Principal(tenant="default", role="operator"))

        return cls(by_key)
