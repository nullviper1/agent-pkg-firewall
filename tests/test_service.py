"""Exercise the public proof exchange and the administrative recovery path."""

import sqlite3
import sys
from collections.abc import Iterator
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from pkgwall import cli, service
from pkgwall.service import (
    Call,
    Challenge,
    Exchange,
    Identity,
    Intent,
    Model,
    Principal,
    Service,
    checksum,
    encode,
    generate,
    make_app,
    open_db,
    provision,
    signing_bytes,
)


@dataclass
class Clock:
    now: int = 1_800_000_000

    def __call__(self) -> int:
        return self.now


@dataclass
class Session:
    api: TestClient
    clock: Clock
    store: Service
    root: Path

    def enroll(self, actor: str, role: str = "admin", tenant: str = "north") -> Path:
        key = self.root / f"{tenant}-{actor}.key"
        user = Principal(actor=actor, tenant=tenant, role=role, audience="staff")
        self.store.enroll(user, generate(key))
        return key

    def post(self, route: str, model: Model, status: int = 200) -> dict[str, Any]:
        response = self.api.post(f"/v1/{route}", json=model.model_dump())
        assert response.status_code == status, response.text
        if status in (200, 403):
            assert response.headers["cache-control"] == "no-store"
        result = dict(response.json())
        if status == 403:
            assert result["decision"] == "refused"
            assert not {"ticket", "events", "nonce"} & result.keys()
        return result

    def request(
        self,
        operation: str = "audit",
        payload: dict[str, Any] | None = None,
        *,
        actor: str = "ops",
        tenant: str = "north",
    ) -> tuple[Intent, Exchange]:
        intent = Intent(
            actor=actor, tenant=tenant, operation=operation, digest=checksum(encode(payload or {}))
        )
        challenge = Challenge.model_validate(self.post("challenge", intent))
        assert challenge.generation == self.store.generation
        assert challenge.deadline == self.clock.now + 30
        key_file = self.root / f"{tenant}-{actor}.key"
        key = Ed25519PrivateKey.from_private_bytes(key_file.read_bytes())
        signature = key.sign(signing_bytes(challenge)).hex()
        return intent, Exchange(challenge=challenge, signature=signature)

    def authorize(
        self,
        operation: str = "audit",
        payload: dict[str, Any] | None = None,
        *,
        actor: str = "ops",
        tenant: str = "north",
    ) -> Call:
        intent, proof = self.request(operation, payload, actor=actor, tenant=tenant)
        ticket = self.post("exchange", proof)["ticket"]
        return Call(intent=intent, ticket=ticket, payload=payload or {})


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    db = tmp_path / "state.db"
    generation = provision(db)
    clock = Clock()
    store = Service(db, clock)
    assert store.generation == generation
    with TestClient(make_app(store)) as api:
        s = Session(api, clock, store, tmp_path)
        s.enroll("ops")
        yield s


def test_key_generation_and_enrollment(session: Session) -> None:
    path = session.enroll("viewer", "reader")
    raw = path.read_bytes()
    pub = Ed25519PrivateKey.from_private_bytes(raw).public_key().public_bytes_raw().hex()
    with pytest.raises(FileExistsError):
        generate(path)
    assert raw == path.read_bytes()
    principal = Principal(tenant="south", actor="new", role="admin", audience="staff")
    with pytest.raises(sqlite3.IntegrityError):
        session.store.enroll(principal, pub)
    with pytest.raises(ValueError):
        session.store.enroll(principal, "invalid")
    with pytest.raises(ValueError):
        session.store.enroll(principal.model_copy(update={"role": "unknown"}), pub)


def test_nonce_and_ticket_replay_across_restart(session: Session) -> None:
    intent, proof = session.request()
    issued = session.post("exchange", proof)
    session.post("exchange", proof, 403)
    command = Call(intent=intent, ticket=issued["ticket"], payload={})
    audit = session.post("call", command)
    assert [e["outcome"] for e in audit["events"]] == ["admin", "refused"]
    for secret in (command.ticket, proof.challenge.nonce, proof.signature):
        assert secret.encode() not in encode(audit)
    restarted = Service(session.store.path, session.clock)
    with TestClient(make_app(restarted)) as api:
        assert api.post("/v1/call", json=command.model_dump()).status_code == 403
        assert api.post("/v1/exchange", json=proof.model_dump()).status_code == 403


def test_invalid_signature_consumes_nonce(session: Session) -> None:
    _, proof = session.request()
    bad = proof.model_copy(update={"signature": "0" * 128})
    session.post("exchange", bad, 403)
    session.post("exchange", proof, 403)


def test_mismatched_command_cannot_change_access(session: Session) -> None:
    session.enroll("reader", "reader")
    session.enroll("second")
    command = session.authorize("revoke", {"actor": "reader"})
    session.post("call", command.model_copy(update={"payload": {"actor": "second"}}), 403)
    session.post("call", command, 403)
    assert session.post("call", session.authorize(actor="second"))["decision"] == "ok"
    assert (
        session.post("call", session.authorize("revoke", {"actor": "reader"}))["decision"]
        == "revoked"
    )


def test_expiry_boundaries(session: Session) -> None:
    _, stale = session.request()
    session.clock.now += 30
    session.post("exchange", stale, 403)
    intent, proof = session.request()
    session.clock.now += 29
    ticket = session.post("exchange", proof)["ticket"]
    session.clock.now += 44
    assert session.post("call", Call(intent=intent, ticket=ticket, payload={}))["decision"] == "ok"
    expired = session.authorize()
    session.clock.now += 45
    session.post("call", expired, 403)


def test_reader_and_tenant_boundaries(session: Session) -> None:
    session.enroll("viewer", "reader")
    session.enroll("ops", tenant="south")
    session.enroll("other", tenant="south")
    session.post("call", session.authorize(actor="viewer"), 403)
    session.post("call", session.authorize("revoke", {"actor": "ops"}, actor="viewer"), 403)
    session.post("call", session.authorize("revoke", {"actor": "ops"}), 403)
    session.post("call", session.authorize("revoke", {"actor": "other"}), 403)
    issued = session.authorize(tenant="south")
    other = issued.intent.model_copy(update={"tenant": "north"})
    session.post("call", issued.model_copy(update={"intent": other}), 403)
    events = session.post("call", session.authorize(actor="other", tenant="south"))["events"]
    assert {e["tenant"] for e in events} == {"south"}
    assert {e["actor"] for e in events} == {"ops", "other"}
    assert (
        session.post(
            "call", session.authorize(payload={"after": events[-1]["seq"]}, tenant="south")
        )["events"]
        == []
    )


def test_revocation_applies_to_outstanding_authority(session: Session) -> None:
    session.enroll("deputy")
    queued = session.authorize(actor="deputy")
    _, challenge = session.request(actor="deputy")
    assert (
        session.post("call", session.authorize("revoke", {"actor": "deputy"}))["decision"]
        == "revoked"
    )
    session.post("call", queued, 403)
    session.post("exchange", challenge, 403)
    _, fresh = session.request(actor="deputy")
    session.post("exchange", fresh, 403)


@pytest.mark.parametrize(
    "payload", [{"after": True}, {"after": -1}, {"after": 2**53}, {"after": "1"}]
)
def test_invalid_audit_cursor(session: Session, payload: dict[str, Any]) -> None:
    result = session.post("call", session.authorize(payload=payload), 400)
    assert result == {"decision": "invalid"}


@pytest.mark.parametrize(
    ("route", "body", "headers"),
    [
        ("challenge", b'{"tenant":"a","tenant":"b"}', {}),
        ("challenge", b'{"actor":"unexpected"}', {}),
        ("challenge", b"\xff", {}),
        ("challenge", b"{}", {"content-type": "text/plain"}),
        ("challenge", b"{}", {"origin": "https://example.invalid"}),
        ("challenge", b"{}", {"content-length": "4194305"}),
        ("challenge", b"{}", {"content-length": "3"}),
        ("challenge", b"{}", {"content-length": "1"}),
        ("exchange", b"null", {}),
        ("call?extra=yes", b"{}", {}),
        ("unknown", b"{}", {}),
    ],
)
def test_invalid_protocol_input(
    session: Session, route: str, body: bytes, headers: dict[str, str]
) -> None:
    response = session.api.post(
        "/v1/" + route, content=body, headers={"content-type": "application/json", **headers}
    )
    assert response.status_code == 400
    assert response.json() == {"decision": "invalid"}


def test_clock_rollback_and_recovery(session: Session) -> None:
    issued = session.authorize()
    session.clock.now -= 1
    assert session.api.get("/healthz").status_code == 503
    assert session.post("call", issued, 503) == {"decision": "unavailable"}
    session.clock.now += 1
    assert session.api.get("/healthz").json() == {"status": "ready"}
    assert session.post("call", issued)["decision"] == "ok"


def test_backup_restore_and_generation_fence(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    issued = session.authorize()
    _, pending = session.request()
    store = session.store
    backup = session.root / "saved.db"
    restored = session.root / "restored.db"
    monkeypatch.setattr(sys, "argv", ["pkgwall", "backup", str(store.path), str(backup)])
    cli.main()
    new_generation = provision(restored, backup)
    assert new_generation != store.generation
    with closing(open_db(restored)) as db:
        assert db.execute("SELECT COUNT(*) FROM pending").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM identities WHERE active=1").fetchone()[0] == 0
    fresh = Service(restored, session.clock)
    with TestClient(make_app(fresh)) as api:
        s = Session(api, session.clock, fresh, session.root)
        s.post("call", issued, 403)
        s.post("exchange", pending, 403)
        s.enroll("recovery")
        events = s.post("call", s.authorize(actor="recovery"))["events"]
        assert any(e["op"] == "enroll" and e["actor"] == "ops" for e in events)
    with closing(open_db(store.path)) as db:
        db.execute("UPDATE config SET generation=?", (new_generation,))
    assert session.api.get("/healthz").status_code == 503
    session.post("call", issued, 503)


def test_database_unavailable(session: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    issued = session.authorize()
    monkeypatch.setenv("APP_DB", str(session.store.path))
    with TestClient(service.factory()) as api:
        session.store.path.rename(session.root / "maintenance.db")
        assert api.get("/healthz").status_code == 503
        session.post("call", issued, 503)
    assert not session.store.path.exists()


def test_client_checks_generation(session: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    # The in-process transport exercises the actual SDK request serialization.
    who = Identity(tenant="north", actor="ops")
    key = session.root / "north-ops.key"

    def transport(*, base_url: str, trust_env: bool, timeout: int) -> TestClient:
        assert base_url == "http://127.0.0.1:8788/v1/" and not trust_env
        return TestClient(make_app(session.store), base_url=base_url)

    monkeypatch.setattr(httpx, "Client", transport)
    with pytest.raises(ValueError, match="unexpected challenge"):
        service.client(8788, who, key, "stale", "audit", {})
    assert service.client(8788, who, key, session.store.generation, "audit", {})["decision"] == "ok"
    with pytest.raises(ValueError, match="port"):
        service.client(0, who, key, session.store.generation, "audit", {})
