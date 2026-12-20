"""Issue a short-lived, single-use, tenant and project bound approval."""

from __future__ import annotations

import secrets
import sqlite3
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as Key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import Field

from .locks import Digest, Identifier, Plan, Strict, canonical, fingerprint, sha

ROLES = {"admin", "curator", "reviewer", "exception", "installer", "reader"}
POLICY = "archive-v1"
WEIGHTS = {"R1": 40, "R2": 35, "R3": 25, "R4": 40, "R5": 45}
SCHEMA = """
CREATE TABLE snapshots(tenant TEXT,project TEXT,reference TEXT UNIQUE,at INTEGER,curator TEXT,
 data BLOB,exception TEXT,reviewer TEXT,used INTEGER DEFAULT 0,PRIMARY KEY(tenant,project));
"""


class Snapshot(Strict):
    plan: Plan
    records: dict[Digest, dict[str, Any]]
    captured: int = Field(ge=0, lt=2**53)
    policy: Digest


class Reference(Strict):
    reference: Digest


class Claims(Strict):
    tenant: Identifier
    project: Identifier
    reviewer: Identifier
    curator: Identifier
    exception: Identifier | None
    policy: Digest
    ruleset: str
    generation: str
    snapshot: Digest
    reference: Digest
    plan: Digest
    issued: int
    expires: int


class Receipt(Strict):
    claims: Claims
    signature: str = Field(pattern=r"^[a-f0-9]{128}$")


class Redemption(Strict):
    plan: Plan
    receipt: Receipt
    policy: Digest
    nonce: Digest


def proof(actor: str, reference: str, nonce: str) -> bytes:
    return b"pkgwall/consumed/v1/" + canonical([actor, reference, nonce])


def reset_after_restore(db: sqlite3.Connection) -> None:
    db.execute("DELETE FROM snapshots")


def decision(
    value: str, reference: str = "", rules: tuple[str, ...] = (), **kwargs: Any
) -> dict[str, Any]:
    return {
        "decision": value,
        "reference": reference,
        "rules": list(rules),
        "risk": min(100, sum(WEIGHTS[r] for r in rules)),
        **kwargs,
    }


def wire(claims: Claims) -> bytes:
    return b"pkgwall/receipt/v1/" + canonical(claims.model_dump())


def signed(key: Key, claims: Claims) -> Receipt:
    return Receipt(claims=claims, signature=key.sign(wire(claims)).hex())


def verify(
    receipt: Receipt,
    pin: str,
    plan_hash: str,
    tenant: str,
    project: str,
    policy: str,
    generation: str,
    now: int,
) -> dict[str, Any]:
    c = receipt.claims
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(
            bytes.fromhex(receipt.signature), wire(c)
        )
    except (ValueError, InvalidSignature):
        return decision("signature", rules=("R1",))
    if (c.tenant, c.project, c.policy, c.generation, c.ruleset) != (
        tenant,
        project,
        policy,
        generation,
        POLICY,
    ):
        return decision("scope", c.reference, ("R1",))
    if c.plan != plan_hash:
        return decision("drift", c.reference, ("R2",))
    if not c.issued <= now < c.expires <= c.issued + 600:
        return decision("expired", c.reference, ("R4",))
    return decision("matches", c.reference)


def assess_plan(snapshot: Snapshot, now: int) -> dict[str, Any]:
    from .evidence import HARD_BLOCKS, assess

    flags: set[str] = set()
    rules: set[str] = set()
    if not snapshot.captured <= now < snapshot.captured + 3600:
        return decision("snapshot_expired", rules=("R4", "R5"))
    if set(snapshot.records) != {a.sha256 for a in snapshot.plan.items}:
        return decision("unresolved", rules=("R5",))
    for item in snapshot.plan.items:
        record = snapshot.records[item.sha256]
        if record.get("source") != item.source:
            return decision("source", rules=("R2",))
        if (
            not isinstance(record.get("observed_at"), int)
            or record["observed_at"] > snapshot.captured
        ):
            return decision("unresolved", rules=("R5",))
        flags.update(assess(item.ecosystem, item.name, item.version, item.sha256, record, now))
        flags.update(item.cues)
    if flags & HARD_BLOCKS:
        return decision("blocked", rules=("R2", "R4"), signals=sorted(flags))
    if flags:
        rules.add("R3")
        if any(
            "unknown" in x or "missing" in x or "unverified" in x or "stale" in x for x in flags
        ):
            rules.add("R5")
        return decision("review", rules=tuple(sorted(rules)), signals=sorted(flags))
    return decision("eligible")


def dispatch(
    db: sqlite3.Connection,
    user: sqlite3.Row,
    op: str,
    data: dict[str, Any],
    now: int,
    key: Key,
    generation: str,
) -> dict[str, Any]:
    tenant, project, actor, role = user["tenant"], user["audience"], user["actor"], user["role"]
    scope = (tenant, project)
    if op == "publish" and role == "curator":
        proposal = Snapshot.model_validate(data)
        result = assess_plan(proposal, now)
        if result["decision"] not in ("eligible", "review"):
            db.execute("DELETE FROM snapshots WHERE tenant=? AND project=?", scope)
            return result
        raw = canonical(proposal.model_dump())
        ref = sha(secrets.token_bytes(32) + raw)
        db.execute(
            "INSERT OR REPLACE INTO snapshots(tenant,project,reference,at,curator,data) VALUES(?,?,?,?,?,?)",
            (*scope, ref, now, actor, raw),
        )
        result.update(reference=ref, plan=fingerprint(proposal.plan), snapshot=sha(raw))
        return result
    allowed = {
        "withdraw": "admin",
        "exception": "exception",
        "approve": "reviewer",
        "consume": "installer",
    }
    if op not in {"inspect", "status"} and allowed.get(op) != role:
        return decision("refused", rules=("R1",))
    row = db.execute("SELECT * FROM snapshots WHERE tenant=? AND project=?", scope).fetchone()
    if row is None:
        return decision("unavailable", rules=("R5",))
    ref = row["reference"]
    if op == "status":
        return decision("current", ref, used=bool(row["used"]), issued=bool(row["reviewer"]))
    if op == "inspect":
        if role not in {"reviewer", "curator", "exception", "admin"}:
            return decision("refused", rules=("R1",))
        proposal = Snapshot.model_validate_json(row["data"])
        return decision(
            "current",
            ref,
            snapshot=proposal.model_dump(),
            used=bool(row["used"]),
            assessment=assess_plan(proposal, now),
            curator=row["curator"],
            reviewer=row["reviewer"],
            exception=row["exception"],
        )
    if op == "consume":
        request = Redemption.model_validate(data)
        check = verify(
            request.receipt,
            key.public_key().public_bytes_raw().hex(),
            fingerprint(request.plan),
            tenant,
            project,
            request.policy,
            generation,
            now,
        )
        if check["decision"] != "matches":
            return check
        if (
            request.receipt.claims.snapshot != sha(row["data"])
            or request.receipt.claims.reviewer != row["reviewer"]
        ):
            return decision("superseded", rules=("R4",))
        expected = request.receipt.claims.reference
    else:
        expected = Reference.model_validate(data).reference
    if expected != ref or row["used"]:
        return decision("superseded", expected, ("R4",))
    if op == "withdraw":
        db.execute("DELETE FROM snapshots WHERE tenant=? AND project=?", scope)
        return decision("withdrawn", ref)
    snapshot = Snapshot.model_validate_json(row["data"])
    outcome = assess_plan(snapshot, now)
    if outcome["decision"] not in ("eligible", "review"):
        return {**outcome, "reference": ref}
    for person in (row["curator"], row["reviewer"], row["exception"]):
        if (
            person
            and not db.execute(
                "SELECT 1 FROM identities WHERE tenant=? AND audience=? AND actor=? AND active=1",
                (*scope, person),
            ).fetchone()
        ):
            return decision("retired", ref, ("R1", "R4"))
    if op == "exception":
        if (
            row["reviewer"]
            or row["exception"]
            or outcome["decision"] != "review"
            or "R5" in outcome["rules"]
        ):
            return decision("refused", ref, ("R1",))
        db.execute("UPDATE snapshots SET exception=? WHERE reference=?", (actor, ref))
        return decision("excepted", ref)
    if outcome["decision"] == "review" and (not row["exception"] or "R5" in outcome["rules"]):
        return {**outcome, "reference": ref}
    if op == "approve":
        if row["reviewer"]:
            return decision("already_issued", ref, ("R4",))
        db.execute("UPDATE snapshots SET reviewer=? WHERE reference=?", (actor, ref))
        claims = Claims(
            tenant=tenant,
            project=project,
            reviewer=actor,
            curator=row["curator"],
            exception=row["exception"],
            policy=snapshot.policy,
            ruleset=POLICY,
            generation=generation,
            snapshot=sha(row["data"]),
            reference=ref,
            plan=fingerprint(snapshot.plan),
            issued=now,
            expires=min(now + 600, snapshot.captured + 3600),
        )
        return decision("approved", ref, receipt=signed(key, claims).model_dump())
    if op == "consume":
        db.execute("UPDATE snapshots SET used=1 WHERE reference=?", (ref,))
        return decision("consumed", ref, proof=key.sign(proof(actor, ref, request.nonce)).hex())
    return decision("refused", ref, ("R1",))


def demo() -> None:
    key = Key.generate()
    pin = key.public_key().public_bytes_raw().hex()
    old = sha(b"reviewed lock")
    args = ("support", "build", sha(b"policy"), "test")
    claims = Claims(
        tenant=args[0],
        project=args[1],
        reviewer="alice",
        curator="bob",
        exception=None,
        policy=args[2],
        ruleset=POLICY,
        generation=args[3],
        reference=sha(b"ref"),
        snapshot=sha(b"snapshot"),
        plan=old,
        issued=100,
        expires=700,
    )
    receipt = signed(key, claims)
    for label, digest, now in [
        ("Reviewed", old, 101),
        ("Changed", sha(b"changed lock"), 101),
        ("Expired", old, 700),
    ]:
        outcome = verify(receipt, pin, digest, *args, now)
        print(label, outcome["decision"], "risk", outcome["risk"])
