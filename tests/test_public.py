from acctlink import (
    bind,
    check_confirmation,
    check_ownership,
    link_batch,
    parse_request,
    validate_request,
)

NOW = 200.0
_MISSING = object()


def _actor(
    actor_id: str = "alice",
    primary_accounts: list[str] | None = None,
    external_identities: list[str] | None = None,
) -> dict:
    return {
        "id": actor_id,
        "primary_accounts": primary_accounts if primary_accounts is not None else ["acct-alice"],
        "external_identities": (
            external_identities if external_identities is not None else ["github:alice"]
        ),
    }


def _token(request_id: str = "req-1", expires_at: float = NOW + 100.0) -> dict:
    return {
        "value": f"token-{request_id}",
        "request_id": request_id,
        "confirmed_by": "alice",
        "expires_at": expires_at,
    }


def _request(
    primary: str = "acct-alice",
    external: str = "github:alice",
    request_id: str = "req-1",
    token: object = _MISSING,
    confirmed: bool = True,
    actor: dict | None = None,
) -> dict:
    if token is _MISSING:
        token = _token(request_id)
    request = {
        "primary": primary,
        "external": external,
        "request_id": request_id,
        "confirmed": confirmed,
        "actor": actor if actor is not None else _actor(),
    }
    if token is not None:
        request["token"] = token
    return request


def test_parse_request_exposes_missing_confirmation() -> None:
    parsed = parse_request(
        {"primary": " acct-alice ", "external": "github:alice", "actor": "alice"}
    )

    assert parsed["primary"] == "acct-alice"
    assert parsed["token"] is None
    assert "missing_confirmation" in validate_request(parsed)


def test_check_ownership_requires_both_sides() -> None:
    request = _request()
    foreign = _actor(
        actor_id="mallory",
        primary_accounts=["acct-mallory"],
        external_identities=["github:mallory"],
    )

    assert check_ownership(request, foreign) is False


def test_check_confirmation_rejects_expired_token() -> None:
    token = _token(expires_at=NOW - 1.0)
    request = _request(token=token, confirmed=True)

    assert check_confirmation(request, token, NOW) is False


def test_bind_is_idempotent() -> None:
    store: dict = {}
    request = _request()

    first = bind(store, request, NOW)
    second = bind(store, request, NOW)

    assert first["ok"] is True
    assert first["created"] is True
    assert second["ok"] is True
    assert second["created"] is False
    assert len(store["bindings"]) == 1


def test_link_batch_handles_requests_independently() -> None:
    store: dict = {}
    first = _request(external="github:alice", request_id="req-1")
    second = _request(external="github:alice-alt", request_id="req-2", token=None)

    outcome = link_batch([first, second], store, NOW)

    assert outcome["results"][0]["ok"] is True
    assert outcome["results"][1]["ok"] is False
    assert len(store["bindings"]) == 1