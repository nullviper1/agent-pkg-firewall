from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pkgwall import cli, install
from pkgwall.domain import proof
from pkgwall.locks import plan
from scripts.action_control import sample
from tests.test_inputs import npm_folder


def invoke(mp: pytest.MonkeyPatch, *args: object) -> None:
    mp.setattr(sys, "argv", ["pkg-wall", *map(str, args)])
    cli.main()


def test_preflight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = tmp_path / "bundle"
    env, receipt, _ = sample(folder)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    doc = tmp_path / "receipt.json"
    doc.write_text(receipt.model_dump_json())
    invoke(monkeypatch, "plan", "pip", folder)
    assert json.loads(capsys.readouterr().out) == plan(folder, "pip").model_dump()
    invoke(monkeypatch, "check", "pip", folder, doc)
    assert json.loads(capsys.readouterr().out)["decision"] == "matches"
    lock = folder / "requirements.txt"
    lock.write_bytes(lock.read_bytes() + b"\n")
    sarif = tmp_path / "failure.sarif"
    with pytest.raises(SystemExit) as e:
        invoke(monkeypatch, "check", "pip", folder, doc, "--sarif", sarif)
    assert e.value.code == 1
    assert json.loads(sarif.read_bytes())["runs"][0]["results"][0]["ruleId"] == "R2"
    assert json.loads(capsys.readouterr().out)["decision"] == "drift"
    doc.write_text("{}")
    with pytest.raises(SystemExit):
        invoke(monkeypatch, "check", "pip", folder, doc)
    assert json.loads(capsys.readouterr().out)["rules"] == ["R5"]
    invoke(monkeypatch, "scan", lock)
    assert "unreadable" in capsys.readouterr().out


@pytest.mark.parametrize("mode", ["ok", "forged", "denied", "drift", "timeout"])
def test_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = tmp_path / "bundle"
    env, receipt, key = sample(folder)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    doc = tmp_path / "receipt.json"
    doc.write_text(receipt.model_dump_json())
    output = tmp_path / "result"
    args = (
        "install",
        "pip",
        folder,
        doc,
        "--target",
        output,
        "--actor",
        "runner",
        "--key",
        "private",
    )
    called = []
    if mode == "drift":
        (folder / "requirements.txt").write_bytes(
            (folder / "requirements.txt").read_bytes() + b"\n"
        )

    def live(*values: Any) -> dict[str, str]:
        assert mode != "drift"
        if mode == "denied":
            return {"decision": "superseded"}
        nonce = values[-1]["nonce"]
        (folder / "requirements.txt").write_text("changed during redemption")
        signature = key.sign(proof("runner", receipt.claims.reference, nonce)).hex()
        return {"decision": "consumed", "proof": signature if mode != "forged" else "0" * 128}

    def manager(cmd: list[str], **kwargs: Any) -> None:
        called.append(cmd)
        assert "--require-hashes" in cmd and "--no-index" in cmd and "--no-deps" in cmd
        assert not kwargs.get("shell") and "PYTHONPATH" not in kwargs["env"]
        stage = kwargs["cwd"]
        assert "changed" not in (stage / "requirements.txt").read_text()
        if mode == "timeout":
            raise subprocess.TimeoutExpired("pip", 180)
        (stage / "out").mkdir()

    monkeypatch.setattr(install, "client", live)
    monkeypatch.setattr(subprocess, "run", manager)
    if mode == "ok":
        invoke(monkeypatch, *args)
        assert output.is_dir()
        assert json.loads(capsys.readouterr().out)["decision"] == "installed"
        with pytest.raises(SystemExit):
            invoke(monkeypatch, *args)
    else:
        with pytest.raises(SystemExit):
            invoke(monkeypatch, *args)
        assert not output.exists()
    assert len(called) == int(mode in ("ok", "timeout"))


def test_npm_localization(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    npm_folder(tmp_path)
    resolution = plan(tmp_path, "npm")
    monkeypatch.setattr(install, "binary", lambda name: str(tmp_path / name))

    def manager(cmd: list[str], **kwargs: Any) -> None:
        assert "--offline" in cmd and "--ignore-scripts" in cmd
        entry = json.loads((tmp_path / "package-lock.json").read_bytes())["packages"][
            "node_modules/example"
        ]
        assert entry["resolved"].startswith("file:archives/")
        assert entry["integrity"] == resolution.items[0].integrity
        (tmp_path / "node_modules").mkdir()

    monkeypatch.setattr(subprocess, "run", manager)
    assert install.materialize(tmp_path, resolution).is_dir()
