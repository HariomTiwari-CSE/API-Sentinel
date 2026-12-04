"""In-memory object ownership tracking learned from successful API responses."""
from __future__ import annotations

from collections import OrderedDict, defaultdict
from itertools import islice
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

    MAX_EXTRACTED_IDS = 10_000
    MAX_RESPONSE_NODES = 20_000
    MAX_RESPONSE_DEPTH = 32

    def __init__(self, max_entries: int = 100_000) -> None:
        self.max_entries = max(1, max_entries)
        self._owners: dict[tuple[str, str], set[str]] = defaultdict(set)
        self._user_objects: dict[tuple[str, str], set[str]] = defaultdict(set)
        self._association_lru: OrderedDict[tuple[str, str, str], None] = OrderedDict()

    def learn(self, user: str, resource: str, object_id: Any) -> bool:
        """Record that `user` legitimately received `object_id` under `resource`."""
        clean_user = (user or "").strip()
        clean_res = (resource or "").strip().lower()
        oid = _normalize_id(object_id)
        if not clean_user or clean_user == "anonymous" or not clean_res or oid is None:
            return False

        key = (clean_res, oid)
        is_new = clean_user not in self._owners[key]
        association = (clean_res, oid, clean_user)
        if not is_new:
            self._association_lru.move_to_end(association)
            return False
        if len(self._association_lru) >= self.max_entries:
            (old_res, old_oid, old_user), _ = self._association_lru.popitem(last=False)
            old_owners = self._owners[(old_res, old_oid)]
            old_owners.discard(old_user)
            if not old_owners:
                self._owners.pop((old_res, old_oid), None)
            old_objects = self._user_objects[(old_user, old_res)]
            old_objects.discard(old_oid)
            if not old_objects:
                self._user_objects.pop((old_user, old_res), None)
        self._owners[key].add(clean_user)
        self._user_objects[(clean_user, clean_res)].add(oid)
        self._association_lru[association] = None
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
        """Walk response containers iteratively with fixed work and output limits."""
        found: list[str] = []
        stack: list[tuple[Any, int]] = [(node, 0)]
        visited = 0
        while stack and visited < self.MAX_RESPONSE_NODES and len(found) < self.MAX_EXTRACTED_IDS:
            current, depth = stack.pop()
            visited += 1
            if depth > self.MAX_RESPONSE_DEPTH:
                continue
            if isinstance(current, list):
                room = max(0, self.MAX_RESPONSE_NODES - visited - len(stack))
                stack.extend((item, depth + 1) for item in reversed(current[:room]))
                continue
            if not isinstance(current, dict):
                continue

            for key in id_keys:
                if key in current:
                    oid = _normalize_id(current[key])
                    if oid is not None:
                        found.append(oid)
                        if len(found) >= self.MAX_EXTRACTED_IDS:
                            break

            room = max(0, self.MAX_RESPONSE_NODES - visited - len(stack))
            children = []
            for key, value in islice(current.items(), room):
                if isinstance(value, list) or (key in ("data", "result", "item") and isinstance(value, dict)):
                    children.append(value)
            stack.extend((child, depth + 1) for child in reversed(children))
        return found

    def is_authorized(self, user: str, resource: str, object_id: Any) -> bool:
        """Return True if `user` has previously been issued `object_id` for `resource`."""
        clean_user = (user or "").strip()
        clean_res = (resource or "").strip().lower()
        oid = _normalize_id(object_id)
        if not clean_user or not clean_res or oid is None:
            return False
        authorized = oid in self._user_objects.get((clean_user, clean_res), ())
        association = (clean_res, oid, clean_user)
        if authorized:
            self._association_lru.move_to_end(association)
        return authorized

    def owners(self, resource: str, object_id: Any) -> set[str]:
        """Return a copy of all known owner user IDs for `(resource, object_id)`."""
        clean_res = (resource or "").strip().lower()
        oid = _normalize_id(object_id)
        if not clean_res or oid is None:
            return set()
        return set(self._owners.get((clean_res, oid), set()))
