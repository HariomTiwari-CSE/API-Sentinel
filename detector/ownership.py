"""In-memory object ownership tracking learned from successful API responses."""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from .models import coerce_json_body


def _singularize(resource: str) -> str:
    lower = resource.lower().strip()
    if lower.endswith("ies") and len(lower) > 3:
        return lower[:-3] + "y"
    if lower.endswith("s") and len(lower) > 1 and not lower.endswith("ss"):
        return lower[:-1]
    return lower


def _normalize_id(value: Any) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        stripped = value.strip()
        return stripped if stripped else None
    return None


class OwnershipMap:
    """Maps `(resource, object_id)` pairs to the users authorized to access them."""

    def __init__(self) -> None:
        self._owners: dict[tuple[str, str], set[str]] = defaultdict(set)
        self._user_objects: dict[tuple[str, str], set[str]] = defaultdict(set)

    def learn(self, user: str, resource: str, object_id: Any) -> bool:
        """Record that `user` legitimately received `object_id` under `resource`."""
        clean_user = (user or "").strip()
        clean_res = (resource or "").strip().lower()
        oid = _normalize_id(object_id)
        if not clean_user or clean_user == "anonymous" or not clean_res or oid is None:
            return False

        key = (clean_res, oid)
        is_new = clean_user not in self._owners[key]
        self._owners[key].add(clean_user)
        self._user_objects[(clean_user, clean_res)].add(oid)
        return is_new

    def learn_response(self, user: str, resource: str, resp_body: Any) -> int:
        """Extract object IDs owned by `user` from a parsed or JSON-string response body."""
        clean_user = (user or "").strip()
        clean_res = (resource or "").strip().lower()
        if not clean_user or clean_user == "anonymous" or not clean_res:
            return 0

        body = coerce_json_body(resp_body)
        if body is None:
            return 0

        singular = _singularize(clean_res)
        id_keys = ("id", f"{singular}_id", f"{clean_res}_id")
        learned = 0

        for oid in self._extract_ids(body, id_keys):
            if self.learn(clean_user, clean_res, oid):
                learned += 1
        return learned

    def _extract_ids(self, node: Any, id_keys: tuple[str, ...]) -> list[str]:
        found: list[str] = []
        if isinstance(node, list):
            for item in node:
                found.extend(self._extract_ids(item, id_keys))
            return found

        if not isinstance(node, dict):
            return found

        for key in id_keys:
            if key in node:
                oid = _normalize_id(node[key])
                if oid is not None:
                    found.append(oid)

        for key, value in node.items():
            if isinstance(value, list):
                found.extend(self._extract_ids(value, id_keys))
            elif key in ("data", "result", "item") and isinstance(value, dict):
                found.extend(self._extract_ids(value, id_keys))
        return found

    def is_authorized(self, user: str, resource: str, object_id: Any) -> bool:
        """Return True if `user` has previously been issued `object_id` for `resource`."""
        clean_user = (user or "").strip()
        clean_res = (resource or "").strip().lower()
        oid = _normalize_id(object_id)
        if not clean_user or not clean_res or oid is None:
            return False
        return oid in self._user_objects.get((clean_user, clean_res), ())

    def owners(self, resource: str, object_id: Any) -> set[str]:
        """Return a copy of all known owner user IDs for `(resource, object_id)`."""
        clean_res = (resource or "").strip().lower()
        oid = _normalize_id(object_id)
        if not clean_res or oid is None:
            return set()
        return set(self._owners.get((clean_res, oid), set()))
