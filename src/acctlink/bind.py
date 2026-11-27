"""Pure account-linking primitives used by the security exercise."""

from __future__ import annotations

from typing import Any

_PRIMARY_ALIASES = ("primary", "primary_account", "account")
_EXTERNAL_ALIASES = ("external", "external_identity", "provider_id")
_TOKEN_ALIASES = ("token", "confirmation_token")


def _clean_text(value: Any) -> str | None:
    if isinstance(value, str):
        value = value.strip()
        return value or None
    return None


def _actor_id(actor: Any) -> str | None:
    if isinstance(actor, dict):
        return _clean_text(actor.get("id"))
    return _clean_text(actor)


def _owned_values(actor: Any, field: str) -> set[str]:
    if not isinstance(actor, dict):
        return set()
    raw = actor.get(field)
    if not isinstance(raw, (list, tuple, set, frozenset)):
        return set()
    return {value for value in raw if isinstance(value, str) and value}


def _owns_primary(actor: Any, primary: str | None) -> bool:
    if not primary:
        return False
    return primary in _owned_values(actor, "primary_accounts")


def _owns_external(actor: Any, external: str | None) -> bool:
    if not external:
        return False
    return external in _owned_values(actor, "external_identities")


def _bindings(store: dict) -> list[dict]:
    bindings = store.setdefault("bindings", [])
    if not isinstance(bindings, list):
        raise TypeError("store bindings must be a list")
    return bindings


def _audit(store: dict) -> list[dict]:
    events = store.setdefault("audit", [])
    if not isinstance(events, list):
        raise TypeError("store audit must be a list")
    return events


def _find_binding(bindings: list[dict], primary: str, external: str) -> dict | None:
    for binding in bindings:
        if binding.get("primary") == primary and binding.get("external") == external:
            return binding
    return None


def _find_binding_by_external(bindings: list[dict], external: str) -> dict | None:
    for binding in bindings:
        if binding.get("external") == external:
            return binding
    return None


def parse_request(req: Any) -> dict:
    """Normalize a binding request into a stable dictionary."""
    empty = {
        "primary": None,
        "external": None,
        "token": None,
        "actor": None,
        "confirmed": False,
        "request_id": None,
        "duplicate_fields": [],
    }
    if not isinstance(req, dict):
        return empty

    duplicates: list[str] = []
    duplicate_set: set[str] = set()
    raw_duplicates = req.get("duplicate_fields")
    if isinstance(raw_duplicates, (list, tuple, set, frozenset)):
        for name in raw_duplicates:
            if isinstance(name, str) and name not in duplicate_set:
                duplicates.append(name)
                duplicate_set.add(name)

    def pick(aliases: tuple[str, ...]) -> Any:
        present = [name for name in aliases if name in req and req[name] is not None]
        if len(present) > 1:
            key = aliases[0]
            if key not in duplicate_set:
                duplicates.append(key)
                duplicate_set.add(key)
        if not present:
            return None
        return req[present[0]]

    primary = _clean_text(pick(_PRIMARY_ALIASES))
    external = _clean_text(pick(_EXTERNAL_ALIASES))

    raw_token = pick(_TOKEN_ALIASES)
    if isinstance(raw_token, dict):
        token = dict(raw_token)
    elif isinstance(raw_token, str) and raw_token.strip():
        token = {"value": raw_token.strip()}
    else:
        token = None

    raw_actor = req.get("actor")
    if isinstance(raw_actor, dict):
        actor = dict(raw_actor)
    elif isinstance(raw_actor, str) and raw_actor.strip():
        actor = {"id": raw_actor.strip()}
    else:
        actor = None

    request_id = req.get("request_id")
    if request_id is None and isinstance(token, dict):
        request_id = token.get("request_id")

    return {
        "primary": primary,
        "external": external,
        "token": token,
        "actor": actor,
        "confirmed": req.get("confirmed") is True,
        "request_id": request_id,
        "duplicate_fields": duplicates,
    }


def check_ownership(request: dict, actor: Any) -> bool:
    """Return whether the actor owns both accounts named in the request."""
    req = parse_request(request)
    primary = req.get("primary")
    external = req.get("external")
    if not primary or not external or actor is None:
        return False
    return _owns_primary(actor, primary) and _owns_external(actor, external)


def check_confirmation(request: dict, token: Any, now: float) -> bool:
    """Verify the confirmation token attached to a binding request."""
    req = parse_request(request)
    if not isinstance(token, dict):
        return False

    value = token.get("value")
    if not isinstance(value, str) or not value:
        return False

    expected = req.get("token")
    if not isinstance(expected, dict) or expected.get("value") != value:
        return False
    if req.get("confirmed") is not True:
        return False

    actor_id = _actor_id(req.get("actor"))
    if not actor_id or token.get("confirmed_by") != actor_id:
        return False

    request_id = req.get("request_id")
    if request_id is not None and token.get("request_id") != request_id:
        return False

    expires_at = token.get("expires_at")
    if isinstance(expires_at, (int, float)) and not isinstance(expires_at, bool):
        if now >= expires_at:
            return False

    return True


def check_unique(store: dict, external: str) -> bool:
    """Return whether an external identity is still available."""
    if not external:
        return False
    bindings = store.get("bindings")
    if not isinstance(bindings, list):
        return True
    return _find_binding_by_external(bindings, external) is None


def bind(store: dict, request: dict, now: float) -> dict:
    """Create a binding for a confirmed request."""
    req = parse_request(request)
    primary = req.get("primary")
    external = req.get("external")

    if not primary or not external:
        return {"ok": False, "error": "invalid_request"}
    if req.get("duplicate_fields"):
        return {"ok": False, "error": "invalid_request"}

    actor = req.get("actor")
    if not check_ownership(req, actor):
        return {"ok": False, "error": "forbidden"}

    token = req.get("token")
    if not token:
        return {"ok": False, "error": "confirmation_required"}
    if not check_confirmation(req, token, now):
        return {"ok": False, "error": "confirmation_invalid"}

    bindings = _bindings(store)
    existing = _find_binding(bindings, primary, external)
    if existing is not None:
        return {"ok": True, "created": False, "binding": dict(existing)}

    if not check_unique(store, external):
        return {"ok": False, "error": "external_already_bound"}

    binding = {
        "primary": primary,
        "external": external,
        "request_id": req.get("request_id"),
        "bound_at": now,
    }
    bindings.append(binding)
    _audit(store).append(
        {
            "event": "bind",
            "primary": primary,
            "external": external,
            "actor": _actor_id(actor),
            "request_id": req.get("request_id"),
            "at": now,
        }
    )
    return {"ok": True, "created": True, "binding": dict(binding)}


def unbind(store: dict, request: dict, now: float, actor: Any) -> dict:
    """Remove an existing binding, leaving an audit record."""
    req = parse_request(request)
    primary = req.get("primary")
    external = req.get("external")

    if not primary or not external:
        return {"ok": False, "error": "invalid_request"}

    effective_actor = actor if actor is not None else req.get("actor")
    if not _owns_primary(effective_actor, primary):
        return {"ok": False, "error": "forbidden"}

    bindings = _bindings(store)
    binding = _find_binding(bindings, primary, external)
    if binding is None:
        return {"ok": True, "removed": False}

    bindings.remove(binding)
    _audit(store).append(
        {
            "event": "unbind",
            "primary": primary,
            "external": external,
            "actor": _actor_id(effective_actor),
            "request_id": req.get("request_id"),
            "at": now,
        }
    )
    return {"ok": True, "removed": True}


def validate_request(request: dict) -> list[str]:
    """Return a list of problems found in a binding request."""
    req = parse_request(request)
    issues: list[str] = []

    if not req.get("primary"):
        issues.append("missing_primary")
    if not req.get("external"):
        issues.append("missing_external")
    if not req.get("actor"):
        issues.append("missing_actor")
    if not req.get("token"):
        issues.append("missing_confirmation")
    if req.get("duplicate_fields"):
        issues.append("duplicate_fields")

    return issues


def link_batch(requests: list[dict], store: dict, now: float) -> dict:
    """Process a sequence of binding requests, each independently."""
    results: list[dict] = []

    for item in requests:
        if not isinstance(item, dict):
            results.append({"ok": False, "error": "invalid_request"})
            continue
        results.append(bind(store, item, now))

    return {
        "ok": bool(results) and all(result.get("ok") is True for result in results),
        "results": results,
        "count": len(results),
    }
