"""Local enrollment and single-use Ed25519 proof of an exact command."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Annotated, Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as Key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError
from starlette.concurrency import run_in_threadpool

from .domain import ROLES, SCHEMA, dispatch, reset_after_restore

SERVICE = "agent-pkg-firewall/v1"
Label = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,95}$")]
Handle = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{43}$")]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Identity(Model):
    tenant: Label
    actor: Label


class Principal(Identity):
    role: Label
    audience: Label


class Intent(Identity):
    operation: Label
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")


class Challenge(Intent):
    nonce: Handle
    generation: Handle
    deadline: int


class Exchange(Model):
    challenge: Challenge
    signature: str = Field(pattern=r"^[0-9a-f]{128}$")


class Call(Model):
    intent: Intent
    ticket: Handle
    payload: dict[str, Any]


def encode(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def checksum(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def signing_bytes(challenge: Challenge) -> bytes:
    return SERVICE.encode() + b"/" + encode(challenge.model_dump())


def generate(path: Path) -> str:
    key = Key.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(key.private_bytes_raw())
    return key.public_key().public_bytes_raw().hex()


def token() -> str:
    return secrets.token_urlsafe(32)


BASE = """
CREATE TABLE config(generation TEXT PRIMARY KEY,service TEXT,clock INTEGER);
CREATE TABLE identities(tenant TEXT,actor TEXT,role TEXT,audience TEXT,pub TEXT UNIQUE,active INTEGER,PRIMARY KEY(tenant,actor));
CREATE TABLE pending(hash TEXT PRIMARY KEY,kind TEXT,tenant TEXT,actor TEXT,intent BLOB,deadline INTEGER);
CREATE INDEX expired ON pending(deadline);
CREATE INDEX user_pending ON pending(tenant,actor);
CREATE TABLE audit(seq INTEGER PRIMARY KEY,at INTEGER,tenant TEXT,actor TEXT,op TEXT,outcome TEXT,reference TEXT);
CREATE INDEX tenant_audit ON audit(tenant,seq);
"""


def open_db(path: Path, *, readonly: bool = False) -> sqlite3.Connection:
    db = sqlite3.connect(
        path.resolve().as_uri() + ("?mode=ro&immutable=1" if readonly else "?mode=rw"),
        uri=True,
        timeout=8,
        isolation_level=None,
    )
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA synchronous=FULL")
    return db


def provision(path: Path, backup: Path | None = None) -> str:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.touch(mode=0o600, exist_ok=False)
    generation = token()
    with closing(open_db(path)) as db:
        if backup is None:
            db.executescript(BASE + SCHEMA)
        else:
            with closing(open_db(backup, readonly=True)) as src:
                src.backup(db)
            if (
                db.execute("PRAGMA integrity_check").fetchone()[0] != "ok"
                or db.execute("PRAGMA foreign_key_check").fetchone()
                or db.execute("SELECT service FROM config").fetchone()[0] != SERVICE
            ):
                raise ValueError("incompatible backup")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("BEGIN IMMEDIATE")
        if backup:
            db.execute("UPDATE identities SET active=0")
            db.execute("DELETE FROM pending")
            reset_after_restore(db)
        db.execute("DELETE FROM config")
        db.execute("INSERT INTO config VALUES(?,?,0)", (generation, SERVICE))
        db.commit()
    generate(path.with_name(path.name + ".key"))
    return generation


class Service:
    def __init__(self, path: Path, clock: Callable[[], int] | None = None):
        self.path = path
        self.signer = Key.from_private_bytes(path.with_name(path.name + ".key").read_bytes())
        self.clock = clock or (lambda: int(time.time()))
        with closing(open_db(path)) as db:
            config = db.execute("SELECT * FROM config").fetchone()
            if config is None or config["service"] != SERVICE:
                raise ValueError("incompatible instance")
            self.generation: str = config["generation"]

    @contextmanager
    def write(self) -> Iterator[tuple[sqlite3.Connection, int]]:
        with closing(open_db(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            now = self.clock()
            if (
                db.execute(
                    "UPDATE config SET clock=? WHERE generation=? AND clock<=?",
                    (now, self.generation, now),
                ).rowcount
                != 1
            ):
                raise sqlite3.DatabaseError("clock or generation changed")
            yield db, now
            db.commit()

    def enroll(self, who: Principal, pub: str) -> None:
        if who.role not in ROLES or len(pub) != 64 or bytes.fromhex(pub).hex() != pub:
            raise ValueError("check role and key")
        with self.write() as (db, now):
            db.execute(
                "INSERT INTO identities VALUES(?,?,?,?,?,1)",
                (who.tenant, who.actor, who.role, who.audience, pub),
            )
            log(db, now, who.tenant, who.actor, "enroll", who.role, checksum(pub.encode()))

    def handle(self, route: str, body: bytes) -> dict[str, Any]:
        models: dict[str, type[Model]] = {"challenge": Intent, "exchange": Exchange, "call": Call}
        model = models[route].model_validate_json(body)
        with self.write() as (db, now):
            db.execute("DELETE FROM pending WHERE deadline<=?", (now,))
            if isinstance(model, Intent):
                intent = model
            elif isinstance(model, Exchange):
                intent = Intent.model_validate(
                    model.challenge.model_dump(exclude={"nonce", "generation", "deadline"})
                )
            elif isinstance(model, Call):
                intent = model.intent
            else:
                raise ValueError("unsupported message")
            ids = (intent.tenant, intent.actor)
            packed = encode(intent.model_dump())
            user = db.execute(
                "SELECT * FROM identities WHERE tenant=? AND actor=? AND active=1", ids
            ).fetchone()

            def denied() -> dict[str, Any]:
                log(db, now, *ids, route, "refused", "")
                return {"decision": "refused"}

            if route == "challenge":
                c = Challenge(
                    **intent.model_dump(),
                    nonce=token(),
                    generation=self.generation,
                    deadline=now + 30,
                )
                count = db.execute(
                    "SELECT count(*) FROM pending WHERE tenant=? AND actor=?", ids
                ).fetchone()[0]
                if user and count < 64:
                    db.execute(
                        "INSERT INTO pending VALUES(?,?,?,?,?,?)",
                        (checksum(signing_bytes(c)), "nonce", *ids, packed, c.deadline),
                    )
                return c.model_dump()
            if not user:
                return denied()
            if isinstance(model, Exchange):
                data = signing_bytes(model.challenge)
                if (
                    db.execute(
                        "DELETE FROM pending WHERE kind='nonce' AND hash=? AND intent=?",
                        (checksum(data), packed),
                    ).rowcount
                    != 1
                ):
                    return denied()
                try:
                    Ed25519PublicKey.from_public_bytes(bytes.fromhex(user["pub"])).verify(
                        bytes.fromhex(model.signature), data
                    )
                except (ValueError, InvalidSignature):
                    return denied()
                ticket = token()
                db.execute(
                    "INSERT INTO pending VALUES(?,?,?,?,?,?)",
                    (checksum(ticket.encode()), "ticket", *ids, packed, now + 45),
                )
                return {"ticket": ticket}
            if not isinstance(model, Call):
                return denied()
            if (
                db.execute(
                    "DELETE FROM pending WHERE kind='ticket' AND hash=? AND intent=?",
                    (checksum(model.ticket.encode()), packed),
                ).rowcount
                != 1
                or checksum(encode(model.payload)) != intent.digest
            ):
                return denied()
            op = intent.operation
            data_in = model.payload
            result: dict[str, Any]
            if op == "audit" and user["role"] == "admin":
                after = TypeAdapter(Annotated[int, Field(ge=0, le=2**53 - 1)]).validate_python(
                    data_in.get("after", 0), strict=True
                )
                rows = db.execute(
                    "SELECT * FROM audit WHERE tenant=? AND seq>? AND op!='audit' ORDER BY seq LIMIT 100",
                    (intent.tenant, after),
                )
                result = {"decision": "ok", "events": [dict(r) for r in rows]}
            elif op == "revoke" and user["role"] == "admin":
                actor = TypeAdapter(Label).validate_python(data_in.get("actor"))
                updated = db.execute(
                    "UPDATE identities SET active=0 WHERE tenant=? AND actor=? AND actor!=? AND active=1",
                    (intent.tenant, actor, intent.actor),
                )
                result = {
                    "decision": "revoked" if updated.rowcount else "refused",
                    "reference": actor,
                }
            else:
                result = dispatch(db, user, op, data_in, now, self.signer, self.generation)
            log(db, now, *ids, op, result["decision"], result.get("reference", ""))
            return result


def log(
    db: sqlite3.Connection, now: int, tenant: str, actor: str, op: str, result: str, reference: str
) -> None:
    db.execute(
        "INSERT INTO audit(at,tenant,actor,op,outcome,reference) VALUES(?,?,?,?,?,?)",
        (now, tenant, actor, op, result, reference),
    )


def client(
    port: int, who: Identity, key: Path, generation: str, operation: str, payload: dict[str, Any]
) -> dict[str, Any]:
    if not 0 < port < 65536:
        raise ValueError("port")
    intent = Intent(
        tenant=who.tenant, actor=who.actor, operation=operation, digest=checksum(encode(payload))
    )
    with httpx.Client(base_url=f"http://127.0.0.1:{port}/v1/", trust_env=False, timeout=30) as http:

        def post(route: str, value: Model) -> dict[str, Any]:
            resp = http.post(
                route,
                content=encode(value.model_dump()),
                headers={"Content-Type": "application/json"},
            )
            resp.raise_for_status()
            return dict(resp.json())

        c = Challenge.model_validate(post("challenge", intent))
        if (
            c.generation != generation
            or c.model_dump(exclude={"generation", "deadline", "nonce"}) != intent.model_dump()
        ):
            raise ValueError("unexpected challenge")
        signature = Key.from_private_bytes(key.read_bytes()).sign(signing_bytes(c)).hex()
        auth = post("exchange", Exchange(challenge=c, signature=signature))
        return post("call", Call(intent=intent, ticket=auth["ticket"], payload=payload))


def unique_pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(items) != len(dict(items)):
        raise ValueError("duplicate field")
    return dict(items)


def make_app(service: Service) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/healthz")
    def health() -> JSONResponse:
        try:
            with service.write():
                return JSONResponse({"status": "ready"})
        except sqlite3.Error:
            return JSONResponse({"status": "unavailable"}, 503)

    @app.post("/v1/{route}")
    async def handle(route: str, request: Request) -> JSONResponse:
        try:
            if (
                route not in ("challenge", "exchange", "call")
                or request.headers.get("origin")
                or request.url.query
            ):
                raise ValueError("route")
            length = int(request.headers.get("content-length", "0"))
            if (
                not 0 < length <= 4194304
                or request.headers.get("content-type", "").split(";")[0] != "application/json"
            ):
                raise ValueError("bounded JSON required")
            buf = bytearray()
            async for piece in request.stream():
                buf.extend(piece)
                if len(buf) > length:
                    raise ValueError("length")
            if len(buf) != length:
                raise ValueError("length")
            json.loads(buf.decode(), object_pairs_hook=unique_pairs)
            data = await run_in_threadpool(service.handle, route, bytes(buf))
            return JSONResponse(
                data,
                403 if data.get("decision") == "refused" else 200,
                headers={"Cache-Control": "no-store"},
            )
        except (ValueError, ValidationError, OverflowError, RecursionError):
            return JSONResponse({"decision": "invalid"}, 400)
        except (sqlite3.Error, OSError, httpx.HTTPError):
            return JSONResponse({"decision": "unavailable"}, 503)

    return app


def factory() -> FastAPI:
    return make_app(Service(Path(os.environ["APP_DB"])))
