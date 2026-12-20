"""Exercise the entire approval lifecycle through the authenticated HTTP boundary."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from fastapi.testclient import TestClient

from pkgwall.domain import Receipt, Snapshot, proof, verify
from pkgwall.evidence import DAY
from pkgwall.locks import Manager, canonical, fingerprint, plan, sha
from pkgwall.service import Call, Principal, Service, generate, make_app, provision
from tests import test_service
from tests.test_evidence import eligible
from tests.test_inputs import npm_folder, python_folder
from tests.test_service import Session

base_session = test_service.session


@pytest.fixture
def site(base_session: Session) -> Session:
    for role in ("curator", "reviewer", "exception", "installer", "reader"):
        base_session.enroll(role, role)
    return base_session


def call(
    site: Session,
    actor: str,
    operation: str,
    payload: dict[str, Any] | None = None,
    *,
    status: int = 200,
    tenant: str = "north",
) -> dict[str, Any]:
    command = site.authorize(operation, payload, actor=actor, tenant=tenant)
    return site.post("call", command, status)


def proposal(site: Session, manager: Manager = "pip", **changes: object) -> Snapshot:
    (npm_folder if manager == "npm" else python_folder)(site.root)
    candidate = plan(site.root, manager)
    (item,) = candidate.items
    now = site.clock.now
    record = eligible(item.ecosystem, item.name, item.version, item.sha256, now)
    return Snapshot(
        plan=candidate,
        records={item.sha256: record | {"source": item.source} | changes},
        captured=now,
        policy=sha(b"deployment policy"),
    )


def publish(site: Session, snapshot: Snapshot) -> dict[str, str]:
    result = call(site, "curator", "publish", snapshot.model_dump())
    assert result["decision"] in {"eligible", "review"}
    assert result["plan"] == fingerprint(snapshot.plan)
    assert result["snapshot"] == sha(canonical(snapshot.model_dump()))
    return {"reference": result["reference"]}


def approve(site: Session, snapshot: Snapshot, ref: dict[str, str]) -> dict[str, Any]:
    result = call(site, "reviewer", "approve", ref)
    assert result["decision"] == "approved"
    receipt = Receipt.model_validate(result["receipt"])
    assert receipt.claims.reference == ref["reference"]
    return {
        "receipt": receipt.model_dump(),
        "plan": snapshot.plan.model_dump(),
        "policy": snapshot.policy,
        "nonce": sha(b"install attempt"),
    }


@pytest.mark.parametrize("manager", ["pip", "uv", "npm"])
def test_single_use_install_and_correlated_audit(site: Session, manager: Manager) -> None:
    snapshot = proposal(site, manager)
    ref = publish(site, snapshot)
    before = call(site, "reviewer", "inspect")
    assert before["snapshot"] == snapshot.model_dump()
    assert before["used"] is False
    call(site, "exception", "exception", ref, status=403)
    payload = approve(site, snapshot, ref)
    assert call(site, "reviewer", "approve", ref)["decision"] == "already_issued"
    receipt = Receipt.model_validate(payload["receipt"])
    claims = receipt.claims
    assert (claims.curator, claims.reviewer, claims.exception) == ("curator", "reviewer", None)
    assert claims.snapshot == sha(canonical(snapshot.model_dump()))
    public = site.store.signer.public_key()
    assert (
        verify(
            receipt,
            public.public_bytes_raw().hex(),
            fingerprint(snapshot.plan),
            "north",
            "staff",
            snapshot.policy,
            site.store.generation,
            site.clock.now,
        )["decision"]
        == "matches"
    )
    command = site.authorize("consume", payload, actor="installer")
    result = site.post("call", command)
    assert result["decision"] == "consumed"
    signature = bytes.fromhex(result["proof"])
    public.verify(signature, proof("installer", claims.reference, payload["nonce"]))
    with pytest.raises(InvalidSignature):
        public.verify(signature, proof("installer", claims.reference, sha(b"different attempt")))
    site.post("call", command, 403)
    again = call(site, "installer", "consume", payload | {"nonce": sha(b"retry")})
    assert again["decision"] == "superseded" and "proof" not in again
    assert call(site, "curator", "inspect")["used"] is True
    events = call(site, "ops", "audit")["events"]
    activity = [(e["actor"], e["outcome"]) for e in events if e["reference"] == claims.reference]
    assert ("curator", "eligible") in activity
    assert ("reviewer", "approved") in activity
    assert activity.count(("installer", "consumed")) == 1
    for secret in (receipt.signature, payload["nonce"], result["proof"]):
        assert secret.encode() not in canonical(events)


def test_roles_are_separate_even_for_an_admin(site: Session) -> None:
    snapshot = proposal(site)
    ref = publish(site, snapshot)
    for actor, op, data in (
        ("reader", "inspect", {}),
        ("installer", "inspect", {}),
        ("reviewer", "publish", snapshot.model_dump()),
        ("curator", "approve", ref),
        ("ops", "approve", ref),
        ("reviewer", "exception", ref),
        ("exception", "approve", ref),
        ("curator", "withdraw", ref),
    ):
        denied = call(site, actor, op, data, status=403)
        assert "snapshot" not in denied and "receipt" not in denied
    payload = approve(site, snapshot, ref)
    call(site, "reviewer", "consume", payload, status=403)
    assert call(site, "ops", "inspect")["used"] is False


def test_scope_isolation_and_explicit_withdrawal(site: Session) -> None:
    snapshot = proposal(site)
    ref = publish(site, snapshot)
    payload = approve(site, snapshot, ref)
    site.enroll("curator", "curator", "south")
    site.enroll("installer", "installer", "south")
    for role in ("curator", "installer"):
        who = Principal(tenant="north", actor="alt-" + role, role=role, audience="billing")
        site.store.enroll(who, generate(site.root / f"north-{who.actor}.key"))
    for tenant, prefix in (("south", ""), ("north", "alt-")):
        curator = prefix + "curator"
        assert call(site, curator, "inspect", tenant=tenant)["decision"] == "unavailable"
        call(site, curator, "publish", snapshot.model_dump(), tenant=tenant)
        result = call(site, prefix + "installer", "consume", payload, tenant=tenant)
        assert result["decision"] == "scope" and "proof" not in result
    assert call(site, "ops", "withdraw", ref)["decision"] == "withdrawn"
    assert call(site, "installer", "consume", payload)["decision"] == "unavailable"
    assert call(site, "alt-curator", "inspect")["decision"] == "current"


def test_invalid_inputs_and_changed_scope_leave_receipt_unspent(site: Session) -> None:
    snapshot = proposal(site)
    ref = publish(site, snapshot)
    payload = approve(site, snapshot, ref)
    for change, reason, rules in (
        ({"policy": sha(b"new policy")}, "scope", ["R1"]),
        ({"plan": payload["plan"] | {"manager": "uv"}}, "drift", ["R2"]),
        ({"receipt": payload["receipt"] | {"signature": "0" * 128}}, "signature", ["R1"]),
    ):
        result = call(site, "installer", "consume", payload | change)
        assert result["decision"] == reason and result["rules"] == rules
        assert "proof" not in result
    for malformed in (payload | {"nonce": True}, payload | {"extra": True}, {}):
        assert call(site, "installer", "consume", malformed, status=400) == {"decision": "invalid"}
    assert call(site, "installer", "consume", payload)["decision"] == "consumed"


def test_republish_identical_bytes_invalidates_the_old_reference(site: Session) -> None:
    snapshot = proposal(site)
    first = publish(site, snapshot)
    original = approve(site, snapshot, first)
    second = publish(site, snapshot)
    assert first != second
    assert call(site, "ops", "withdraw", first)["decision"] == "superseded"
    assert call(site, "reviewer", "approve", first)["decision"] == "superseded"
    assert call(site, "installer", "consume", original)["decision"] == "superseded"
    fresh = approve(site, snapshot, second)
    assert call(site, "installer", "consume", original)["decision"] == "superseded"
    assert call(site, "installer", "consume", fresh)["decision"] == "consumed"


def test_blocked_update_retires_existing_receipt(site: Session) -> None:
    snapshot = proposal(site)
    payload = approve(site, snapshot, publish(site, snapshot))
    updated = proposal(site, reports=[site.clock.now])
    result = call(site, "curator", "publish", updated.model_dump())
    assert result["decision"] == "blocked" and "known_report" in result["signals"]
    assert result["risk"] == 75 and result["rules"] == ["R2", "R4"]
    assert call(site, "installer", "consume", payload)["decision"] == "unavailable"


def test_unresolvable_snapshot_never_issues_an_approval(site: Session) -> None:
    snapshot = proposal(site)
    for data, reason in (
        (snapshot.model_dump() | {"records": {}}, "unresolved"),
        (proposal(site, observed_at=site.clock.now + 1).model_dump(), "unresolved"),
        (proposal(site, source="different").model_dump(), "source"),
        (snapshot.model_dump() | {"captured": site.clock.now + 1}, "snapshot_expired"),
    ):
        result = call(site, "curator", "publish", data)
        assert result["decision"] == reason and result["risk"] > 0
        assert call(site, "reviewer", "inspect")["decision"] == "unavailable"
    call(site, "curator", "publish", snapshot.model_dump() | {"captured": True}, status=400)


def test_missing_provenance_cannot_be_excepted(site: Session) -> None:
    snapshot = proposal(site, provenance=None)
    ref = publish(site, snapshot)
    call(site, "exception", "exception", ref, status=403)
    result = call(site, "reviewer", "approve", ref)
    assert result["decision"] == "review" and result["rules"] == ["R3", "R5"]
    assert result["risk"] == 70 and "receipt" not in result


def test_exception_allows_only_the_reviewed_snapshot(site: Session) -> None:
    snapshot = proposal(site, reputation="limited")
    ref = publish(site, snapshot)
    assert call(site, "exception", "exception", ref)["decision"] == "excepted"
    request = approve(site, snapshot, ref)
    site.clock.now += 599
    assert call(site, "installer", "consume", request)["decision"] == "consumed"
    replacement = publish(site, snapshot)
    call(site, "exception", "exception", ref | {"reason": "old"}, status=400)
    assert call(site, "exception", "exception", ref)["decision"] == "superseded"
    result = call(site, "reviewer", "approve", replacement)
    assert result["decision"] == "review" and "receipt" not in result
    assert result["risk"] == 25 and result["signals"] == ["limited_reputation"]


@pytest.mark.parametrize("actor", ["curator", "reviewer", "exception", "installer"])
def test_retiring_a_party_fences_outstanding_install(site: Session, actor: str) -> None:
    snapshot = proposal(site, reputation="limited")
    ref = publish(site, snapshot)
    assert call(site, "reviewer", "approve", ref)["decision"] == "review"
    assert call(site, "exception", "exception", ref)["decision"] == "excepted"
    call(site, "exception", "exception", ref, status=403)
    payload = approve(site, snapshot, ref)
    assert payload["receipt"]["claims"]["exception"] == "exception"
    pending = site.authorize("consume", payload, actor="installer")
    assert call(site, "ops", "revoke", {"actor": actor})["decision"] == "revoked"
    if actor == "installer":
        site.post("call", pending, 403)
    else:
        result = site.post("call", pending)
        assert result["decision"] == "retired" and "proof" not in result
    assert call(site, "ops", "inspect")["used"] is False


@pytest.mark.parametrize("operation", ["approve", "consume"])
def test_exception_cannot_cover_evidence_that_later_goes_stale(
    site: Session, operation: str
) -> None:
    snapshot = proposal(site, reputation="limited", observed_at=site.clock.now - DAY)
    ref = publish(site, snapshot)
    assert call(site, "exception", "exception", ref)["decision"] == "excepted"
    actor = "installer" if operation == "consume" else "reviewer"
    payload = approve(site, snapshot, ref) if operation == "consume" else ref
    site.clock.now += 1
    result = call(site, actor, operation, payload)
    assert result["decision"] == "review" and "R5" in result["rules"]
    assert "snapshot_stale" in result["signals"]
    assert "proof" not in result and "receipt" not in result


@pytest.mark.parametrize(("age", "ttl"), [(0, 600), (3599, 1)])
def test_exclusive_receipt_and_snapshot_deadlines(site: Session, age: int, ttl: int) -> None:
    snapshot = proposal(site)
    ref = publish(site, snapshot)
    site.clock.now += age
    payload = approve(site, snapshot, ref)
    assert payload["receipt"]["claims"]["expires"] == site.clock.now + ttl
    site.clock.now += ttl
    result = call(site, "installer", "consume", payload)
    assert result["decision"] == "expired" and "proof" not in result
    site.clock.now = snapshot.captured + 3600
    assert call(site, "reviewer", "approve", ref)["decision"] == "snapshot_expired"


def test_restore_rotates_signer_and_drops_inflight_snapshots(site: Session) -> None:
    snapshot = proposal(site)
    payload = approve(site, snapshot, publish(site, snapshot))
    target = site.root / "recovered.db"
    provision(target, site.store.path)
    store = Service(target, site.clock)
    assert store.generation != site.store.generation
    with TestClient(make_app(store)) as api:
        recovered = Session(api, site.clock, store, site.root)
        recovered.enroll("new-curator", "curator")
        recovered.enroll("new-installer", "installer")
        assert call(recovered, "new-curator", "inspect")["decision"] == "unavailable"
        call(recovered, "new-curator", "publish", snapshot.model_dump())
        result = call(recovered, "new-installer", "consume", payload)
        assert result["decision"] == "signature" and "proof" not in result


def test_two_valid_tickets_race_for_one_receipt(site: Session) -> None:
    snapshot = proposal(site)
    payload = approve(site, snapshot, publish(site, snapshot))
    calls = [
        site.authorize("consume", payload | {"nonce": sha(attempt)}, actor="installer")
        for attempt in (b"first", b"second")
    ]
    barrier = Barrier(2, timeout=10)

    def redeem(command: Call) -> dict[str, Any]:
        barrier.wait()
        return site.post("call", command)

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(redeem, calls))
    assert sorted(r["decision"] for r in results) == ["consumed", "superseded"]
    assert sum("proof" in r for r in results) == 1
