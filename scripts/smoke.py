"""Exercise the running service in a dedicated disposable Compose project."""

import os
import secrets
import subprocess  # nosec B404
import tempfile
from pathlib import Path
from typing import Any

from pkgwall.service import Identity, client, generate


def compose(*args: str) -> str:
    command = ["docker", "compose", *args]
    raw = subprocess.check_output(command, timeout=150, text=True)  # nosec B603
    return raw.strip()


def check(ok: bool) -> None:
    if not ok:
        raise RuntimeError("service decision mismatch")


def main() -> None:
    if not os.environ.get("COMPOSE_PROJECT_NAME", "").startswith("pkgwall-check-"):
        raise SystemExit("Choose a disposable pkgwall-check- project")

    def operator(op: str, *args: str) -> str:
        return compose("exec", "-T", "api", "pkg-wall", op, "/state/app.db", *args)

    generation = operator("info")
    tenant = "test-" + secrets.token_hex(4)
    port = int(os.environ.get("APP_PORT", "8789"))
    with tempfile.TemporaryDirectory() as tmp:

        def enroll(role: str) -> None:
            operator("enroll", tenant, role, role, "support", generate(Path(tmp) / role))

        def call(actor: str, op: str, /, **kw: Any) -> dict[str, Any]:
            return client(
                port, Identity(tenant=tenant, actor=actor), Path(tmp) / actor, generation, op, kw
            )

        from argparse import Namespace
        from time import perf_counter, time

        from pkgwall.domain import Receipt
        from pkgwall.install import install
        from pkgwall.locks import Manager, plan, sha
        from tests.test_evidence import eligible
        from tests.test_inputs import python_folder

        for role in ("admin", "reviewer", "curator", "installer"):
            enroll(role)
        policy = sha(b"test policy")
        os.environ.update(
            WALL_PIN=operator("pin"),
            WALL_POLICY=policy,
            WALL_PROJECT="support",
            WALL_GENERATION=generation,
            WALL_TENANT=tenant,
        )

        def publish(folder: Path, manager: Manager) -> tuple[Receipt, dict[str, Any]]:
            candidate = plan(folder, manager)
            (item,) = candidate.items
            now = int(time())
            record = eligible(item.ecosystem, item.name, item.version, item.sha256, now)
            record["source"] = item.source
            payload = dict(
                plan=candidate.model_dump(),
                policy=policy,
                captured=now,
                records={item.sha256: record},
            )
            ref = call("curator", "publish", **payload)["reference"]
            check(call("reviewer", "inspect")["snapshot"] == payload)
            receipt = call("reviewer", "approve", reference=ref)["receipt"]
            return Receipt.model_validate(receipt), dict(
                receipt=receipt,
                plan=candidate.model_dump(),
                policy=policy,
                nonce=secrets.token_hex(32),
            )

        root = Path(tmp) / "bundle"
        python_folder(root)
        _, request = publish(root, "pip")
        check(call("installer", "consume", **request)["decision"] == "consumed")
        compose("up", "-d", "--force-recreate", "--no-build", "--wait", "--wait-timeout", "100")
        check(call("installer", "consume", **request)["decision"] == "superseded")
        _, request = publish(root, "pip")
        check(
            call("admin", "withdraw", reference=request["receipt"]["claims"]["reference"])[
                "decision"
            ]
            == "withdrawn"
        )
        check(call("installer", "consume", **request)["decision"] == "unavailable")
        print("Signed exchange, replay after restart and withdrawal verified.")
        if "NATIVE_CONTROLS" in os.environ:
            base = Path(os.environ["NATIVE_CONTROLS"]).resolve()
            managers: list[Manager] = ["pip", "uv", "npm"]
            for m in managers:
                folder = base / ("node" if m == "npm" else "python")
                control = plan(folder, m)
                expected = (
                    "7b75c1057198cf97696909a9bee176c9c5e9bcb5b03bf3ecef2f484defadd51e"
                    if m == "npm"
                    else "5fc45236b9446107ff2415ce77c807cee2862cb6fac22b8a73826d0693b0980e"
                )
                check(len(control.items) == 1 and control.items[0].sha256 == expected)
                receipt, request = publish(folder, m)
                target = Path(tmp) / m
                args = Namespace(
                    actor="installer",
                    key=Path(tmp) / "installer",
                    target=target,
                    port=port,
                    manager=m,
                    folder=folder,
                )
                start = perf_counter()
                check(install(args, receipt)["decision"] == "installed")
                check(
                    (
                        target
                        / ("is-number/package.json" if m == "npm" else "packaging/__init__.py")
                    ).is_file()
                )
                duration = round(1000 * (perf_counter() - start), 1)
                check(call("installer", "consume", **request)["decision"] == "superseded")
                print(m, "installed once", duration, "ms")
        check(bool(call("admin", "audit")["events"]))
        snapshot = "/state/" + tenant + ".db"
        recovered = "/state/" + tenant + "-new.db"
        operator("backup", snapshot)
        check(
            compose("exec", "-T", "api", "pkg-wall", "restore", recovered, snapshot) != generation
        )
        check(compose("exec", "-T", "api", "pkg-wall", "pin", recovered) != os.environ["WALL_PIN"])
        print("Backup restored with new generation and signer.")


if __name__ == "__main__":
    main()
