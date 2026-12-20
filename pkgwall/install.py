"""Build the native manager's entire input inside a private staging directory."""

import argparse
import base64
import json
import os
import secrets
import shutil
import subprocess  # nosec B404
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .domain import Receipt, decision, proof, verify
from .locks import Manager, Plan, canonical, fingerprint, object_data, plan, read, setup_cues, sha
from .report import findings
from .service import Identity, client


def check(document: Receipt, resolution: Plan) -> dict[str, Any]:
    return verify(
        document,
        os.environ["WALL_PIN"],
        fingerprint(resolution),
        os.environ["WALL_TENANT"],
        os.environ["WALL_PROJECT"],
        os.environ["WALL_POLICY"],
        os.environ["WALL_GENERATION"],
        int(time.time()),
    )


def copy_inputs(folder: Path, manager: Manager, stage: Path) -> Plan:
    if any(p.is_symlink() or p.is_junction() for p in (folder, folder / "archives")):
        raise ValueError("indirect folder")
    if manager != "npm" and (folder / "setup.py").exists():
        raise ValueError("source installation excluded")
    files = ["package-lock.json", "package.json"] if manager == "npm" else ["requirements.txt"]
    for filename in files:
        (stage / filename).write_bytes(read(folder / filename))
    archives = stage / "archives"
    archives.mkdir()
    size = 0
    for n, path in enumerate((folder / "archives").iterdir()):
        if n >= 3500 or path.suffix != (".tgz" if manager == "npm" else ".whl"):
            raise ValueError("invalid archive set")
        data = read(path, 128 * 1024 * 1024)
        size += len(data)
        if size > 1024**3:
            raise ValueError("bundle too large")
        (archives / path.name).write_bytes(data)
    return plan(stage, manager)


def binary(name: str) -> str:
    found = shutil.which(name)
    if not found or not os.path.isabs(found):
        raise ValueError("manager missing")
    return found


def materialize(stage: Path, resolution: Plan) -> Path:
    # Manager inputs and output stay inside a trusted scratch parent. No shell or caller flags.
    manager = resolution.manager
    env = {
        k: os.environ[k] for k in ("PATH", "SystemRoot", "TMP", "TEMP", "WINDIR") if k in os.environ
    }
    env.update(
        HOME=str(stage),
        USERPROFILE=str(stage),
        PIP_CONFIG_FILE=os.devnull,
        UV_PYTHON_DOWNLOADS="never",
        UV_CACHE_DIR=str(stage / "cache"),
    )
    output = stage / "out"
    if manager == "npm":
        lock = object_data(read(stage / "package-lock.json"))
        # Keep the checked SRI. Replace registry lookups with exact local digest filenames.
        for item in resolution.items:
            filename = sha(base64.b64decode(item.integrity[7:])) + ".tgz"
            lock["packages"][item.location]["resolved"] = "file:archives/" + filename
        (stage / "package-lock.json").write_bytes(canonical(lock))
        if os.name == "nt":
            node = Path(binary("node.exe"))
            runner = [str(node), str(node.parent / "node_modules/npm/bin/npm-cli.js")]
        else:
            runner = [binary("npm")]
        cmd = [
            *runner,
            "ci",
            "--offline",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
            "--no-bin-links",
            "--cache=./cache",
            "--userconfig=./user.rc",
            "--globalconfig=./global.rc",
        ]
        output = stage / "node_modules"
    else:
        runner = (
            [sys.executable, "-I", "-m", "pip", "--isolated"]
            if manager == "pip"
            else [binary("uv"), "--no-config", "--offline", "pip"]
        )
        cmd = [
            *runner,
            "install",
            "--no-index",
            "--no-deps",
            "--only-binary=:all:",
            "--require-hashes",
            "--find-links=archives",
            "--target=out",
            "-r",
            "requirements.txt",
        ]
    subprocess.run(
        cmd,
        env=env,
        cwd=stage,
        check=True,
        timeout=180,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )  # nosec B603
    if not output.is_dir():
        raise ValueError("manager produced no result")
    return output


def scratch(parent: Path) -> tempfile.TemporaryDirectory[str]:
    # Windows npm caches can exceed MAX_PATH during Python cleanup.
    directory = str(parent.resolve())
    if os.name == "nt" and directory[1:3] == ":\\":
        directory = "\\\\?\\" + directory
    return tempfile.TemporaryDirectory(dir=directory)


def install(args: argparse.Namespace, receipt: Receipt) -> dict[str, Any]:
    target = args.target.absolute()
    if target.exists() or target.is_symlink():
        raise ValueError("target exists")
    with scratch(target.parent) as tmp:
        stage = Path(tmp.removeprefix("\\\\?\\") if os.name == "nt" else tmp)
        resolution = copy_inputs(args.folder, args.manager, stage)
        result = check(receipt, resolution)
        if result["decision"] != "matches":
            return result
        nonce = secrets.token_hex(32)
        who = Identity(tenant=os.environ["WALL_TENANT"], actor=args.actor)
        payload = {
            "plan": resolution.model_dump(),
            "policy": os.environ["WALL_POLICY"],
            "receipt": receipt.model_dump(),
            "nonce": nonce,
        }
        outcome = client(
            args.port, who, args.key, os.environ["WALL_GENERATION"], "consume", payload
        )
        if outcome["decision"] != "consumed":
            return decision("denied", rules=("R4",))
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(os.environ["WALL_PIN"])).verify(
                bytes.fromhex(outcome["proof"]), proof(args.actor, receipt.claims.reference, nonce)
            )
        except InvalidSignature:
            return decision("signature", rules=("R1",))
        result = check(receipt, resolution)
        if result["decision"] != "matches":
            return result
        output = materialize(stage, resolution)
        if target.exists():
            raise ValueError("target changed")
        output.rename(target)
        return decision("installed", receipt.claims.reference)


def execute(args: argparse.Namespace) -> None:
    if args.op == "scan":
        print(json.dumps(setup_cues(read(args.file, 131072))))
        return
    if args.op == "plan":
        print(plan(args.folder, args.manager).model_dump_json(indent=2))
        return
    try:
        receipt = Receipt.model_validate(object_data(read(args.receipt, 16384)))
        result = (
            install(args, receipt)
            if args.op == "install"
            else check(receipt, plan(args.folder, args.manager))
        )
    except (OSError, ValueError, KeyError, EOFError, RecursionError, subprocess.SubprocessError):
        result = decision("incomplete", rules=("R5",))
    if args.sarif:
        with args.sarif.open("x", encoding="utf-8") as fp:
            json.dump(findings([result]), fp)
    print(json.dumps(result, sort_keys=True))
    if result["decision"] != ("installed" if args.op == "install" else "matches"):
        raise SystemExit(1)
