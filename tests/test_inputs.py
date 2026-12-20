"""Static, inert candidate inputs. No package manager or sample code runs here."""

import base64
import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any

import pytest

from pkgwall.locks import (
    archive_manifest,
    fingerprint,
    hooks,
    npm_identity,
    object_data,
    plan,
    read,
    setup_cues,
    target,
)

WHEEL = "example-1.0.0-py3-none-any.whl"
PACKAGE_PATH = "node_modules/example"
REGISTRY = "https://registry.npmjs.org/example/-/example-1.0.0.tgz"


def python_folder(folder: Path) -> None:
    """Make an inert wheel filename and matching lock for approval tests only."""
    archives = folder / "archives"
    archives.mkdir(parents=True, exist_ok=True)
    contents = b"Static approval fixture. This is not an installable wheel.\n"
    (archives / WHEEL).write_bytes(contents)
    digest = hashlib.sha256(contents).hexdigest()
    (folder / "requirements.txt").write_bytes(f"example==1.0.0 --hash=sha256:{digest}\n".encode())


def _json(data: object) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def _tgz(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in entries:
            header = tarfile.TarInfo(name)
            header.size = len(data)
            archive.addfile(header, io.BytesIO(data))
    return gzip.compress(buf.getvalue(), mtime=0)


def _write_npm(folder: Path, metadata: dict[str, Any]) -> None:
    archives = folder / "archives"
    archives.mkdir(parents=True, exist_ok=True)
    data = _tgz([("package/package.json", _json(metadata))])
    digest = hashlib.sha512(data).digest()
    (archives / f"{hashlib.sha256(digest).hexdigest()}.tgz").write_bytes(data)
    root = {"name": "demo", "version": "1.0.0", "dependencies": {"example": "1.0.0"}}
    item = {
        "resolved": REGISTRY,
        "version": "1.0.0",
        "integrity": "sha512-" + base64.b64encode(digest).decode(),
    }
    lock = {
        "name": "demo",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {"": root, PACKAGE_PATH: item},
    }
    (folder / "package.json").write_bytes(_json(root))
    (folder / "package-lock.json").write_bytes(_json(lock))


def npm_folder(folder: Path) -> None:
    """Make an npm v3 candidate with one script-free package and a SHA-512 lock."""
    _write_npm(folder, {"name": "example", "version": "1.0.0"})


def test_python_plan_binds_manager_platform_and_lock_bytes(tmp_path: Path) -> None:
    python_folder(tmp_path)
    pip_plan = plan(tmp_path, "pip")
    uv_plan = plan(tmp_path, "uv")
    assert pip_plan.items == uv_plan.items
    assert fingerprint(pip_plan) != fingerprint(uv_plan)
    assert pip_plan.platform == target()
    assert pip_plan.manifest is None
    (item,) = pip_plan.items
    assert item.ecosystem == "pypi" and item.name == "example"
    assert item.location == WHEEL and item.source == "https://pypi.org/simple/example/"
    assert item.sha256 == hashlib.sha256((tmp_path / "archives" / WHEEL).read_bytes()).hexdigest()
    assert item.integrity == "sha256:" + item.sha256
    lock = tmp_path / "requirements.txt"
    lock.write_bytes(b"# Review copy\n\n" + lock.read_bytes())
    reformatted = plan(tmp_path, "pip")
    assert reformatted.items == pip_plan.items
    assert fingerprint(reformatted) != fingerprint(pip_plan)


def test_canonical_python_identity(tmp_path: Path) -> None:
    python_folder(tmp_path)
    wheel = tmp_path / "archives" / WHEEL
    wheel.rename(wheel.with_name("my_example-1.0.0-py3-none-any.whl"))
    lock = tmp_path / "requirements.txt"
    mixed = lock.read_bytes().replace(b"example", b"My.Example")
    lock.write_bytes(mixed)
    assert plan(tmp_path, "uv").items[0].name == "my-example"
    lock.write_bytes(mixed + mixed.replace(b"My.Example", b"my_example"))
    with pytest.raises(ValueError):
        plan(tmp_path, "uv")


@pytest.mark.parametrize("change", ["missing", "extra", "changed", "version", "source"])
def test_wheel_drift(tmp_path: Path, change: str) -> None:
    python_folder(tmp_path)
    wheel = tmp_path / "archives" / WHEEL
    if change == "missing":
        wheel.rename(tmp_path / WHEEL)
    elif change == "extra":
        wheel.with_name("other-1.0.0-py3-none-any.whl").write_bytes(b"extra")
    elif change == "changed":
        wheel.write_bytes(b"changed")
    elif change == "version":
        wheel.rename(wheel.with_name("example-1.0.1-py3-none-any.whl"))
    else:
        (tmp_path / "setup.py").write_bytes(b"# Local build input")
    with pytest.raises(ValueError):
        plan(tmp_path, "pip")


@pytest.mark.parametrize(
    "line",
    [
        b"example==1.0.0",
        b"example>=1.0.0 --hash=sha256:" + b"0" * 64,
        b"example==1.0.0 --hash=sha256:abc",
        b"example==1.0.0 --hash=sha512:" + b"0" * 128,
    ],
)
def test_unsupported_requirements(tmp_path: Path, line: bytes) -> None:
    python_folder(tmp_path)
    (tmp_path / "requirements.txt").write_bytes(line + b"\n")
    with pytest.raises(ValueError):
        plan(tmp_path, "pip")


@pytest.mark.parametrize(
    ("source", "cues"),
    [
        (b"metadata = 'run() and get() are examples'", ["source_build"]),
        (
            b"sample.run()\nsample.get()\nsample.run()",
            ["network_build", "shell_build", "source_build"],
        ),
        (b"check_call()", ["shell_build", "source_build"]),
        (b"request()", ["network_build", "source_build"]),
        (b"unfinished(", ["unreadable_build"]),
        (b"\xff", ["unreadable_build"]),
        (b" " * 131_073, ["unreadable_build"]),
    ],
)
def test_python_build_syntax_only(source: bytes, cues: list[str]) -> None:
    assert setup_cues(source) == cues


def test_npm_plan_binds_manifest_and_lock_independently(tmp_path: Path) -> None:
    npm_folder(tmp_path)
    baseline = plan(tmp_path, "npm")
    (item,) = baseline.items
    assert item.name == "example" and item.version == "1.0.0"
    assert item.location == PACKAGE_PATH and item.source == REGISTRY
    assert item.ecosystem == "npm" and not item.cues
    raw = next((tmp_path / "archives").iterdir()).read_bytes()
    assert item.sha256 == hashlib.sha256(raw).hexdigest()
    assert item.integrity == "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()
    root = tmp_path / "package.json"
    root.write_bytes(root.read_bytes() + b"\n")
    current = plan(tmp_path, "npm")
    assert current.lock == baseline.lock and current.manifest != baseline.manifest
    assert fingerprint(current) != fingerprint(baseline)
    lock = tmp_path / "package-lock.json"
    lock.write_bytes(lock.read_bytes() + b"\n")
    changed = plan(tmp_path, "npm")
    assert changed.manifest == current.manifest and changed.lock != current.lock
    assert fingerprint(current) != fingerprint(changed)


def test_npm_archive_drift(tmp_path: Path) -> None:
    npm_folder(tmp_path)
    archive = next((tmp_path / "archives").iterdir())
    archive.write_bytes(archive.read_bytes() + b"changed")
    with pytest.raises(ValueError, match="archive drift"):
        plan(tmp_path, "npm")


def test_npm_internal_identity_must_match(tmp_path: Path) -> None:
    _write_npm(tmp_path, {"name": "other", "version": "1.0.0"})
    with pytest.raises(ValueError, match="manifest identity"):
        plan(tmp_path, "npm")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("link", True),
        ("inBundle", True),
        ("name", "alias"),
        ("version", "latest"),
        ("resolved", "https://mirror.example.invalid/example/-/example-1.0.0.tgz"),
        ("resolved", REGISTRY + "?alternate=true"),
        ("integrity", "sha256-invalid"),
        ("integrity", "sha512-YWJj"),
    ],
)
def test_npm_unsupported_identity(tmp_path: Path, field: str, value: object) -> None:
    npm_folder(tmp_path)
    path = tmp_path / "package-lock.json"
    lock = json.loads(path.read_bytes())
    lock["packages"][PACKAGE_PATH][field] = value
    path.write_bytes(_json(lock))
    with pytest.raises(ValueError):
        plan(tmp_path, "npm")


def test_scoped_package_at_nested_location(tmp_path: Path) -> None:
    npm_folder(tmp_path)
    lock = json.loads((tmp_path / "package-lock.json").read_bytes())
    item = lock["packages"][PACKAGE_PATH]
    item["resolved"] = "https://registry.npmjs.org/@team/example/-/example-1.0.0.tgz"
    assert (
        npm_identity("node_modules/parent/node_modules/@team/example", item)[0] == "@team/example"
    )
    with pytest.raises(ValueError):
        npm_identity("workspace/@team/example", item)


@pytest.mark.parametrize(
    "field",
    ["workspaces", "overrides", "bundleDependencies", "bundledDependencies", "dependencies"],
)
def test_npm_manifest_constraints(tmp_path: Path, field: str) -> None:
    npm_folder(tmp_path)
    root = tmp_path / "package.json"
    data = json.loads(root.read_bytes())
    data[field] = {}
    root.write_bytes(_json(data))
    with pytest.raises(ValueError):
        plan(tmp_path, "npm")


def test_npm_hooks_from_root_and_archive(tmp_path: Path) -> None:
    _write_npm(tmp_path, {"name": "example", "version": "1.0.0", "scripts": {"prepare": "FETCH"}})
    root = tmp_path / "package.json"
    data = json.loads(root.read_bytes())
    data["scripts"] = {"preinstall": "sh", "test": "ignored"}
    root.write_bytes(_json(data))
    assert plan(tmp_path, "npm").items[0].cues == ["lifecycle", "network_install", "shell_install"]
    assert hooks({"scripts": {"test": "fetch"}}) == []


def test_npm_lock_declares_lifecycle(tmp_path: Path) -> None:
    npm_folder(tmp_path)
    path = tmp_path / "package-lock.json"
    lock = json.loads(path.read_bytes())
    lock["packages"][PACKAGE_PATH]["hasInstallScript"] = True
    path.write_bytes(_json(lock))
    assert plan(tmp_path, "npm").items[0].cues == ["lifecycle"]


@pytest.mark.parametrize("scripts", [None, [], {"postinstall": False}])
def test_bad_lifecycle_metadata(scripts: object) -> None:
    with pytest.raises(ValueError):
        hooks({"scripts": scripts})


@pytest.mark.parametrize(
    "entries",
    [
        [("package/readme.txt", b"documentation")],
        [("package/package.json", b"{}"), ("package/package.json", b"{}")],
        [("metadata.json", b"{}")],
        [("package/package.json", b" " * 512_001)],
    ],
    ids=["missing", "duplicate", "outside-package", "oversize"],
)
def test_archive_metadata_limits(entries: list[tuple[str, bytes]]) -> None:
    with pytest.raises(ValueError):
        archive_manifest(_tgz(entries))


def test_bounded_inputs(tmp_path: Path) -> None:
    data = tmp_path / "small"
    data.write_bytes(b"1234")
    assert read(data, 4) == b"1234"
    with pytest.raises(ValueError):
        read(data, 3)
    with pytest.raises(ValueError):
        read(tmp_path)
    with pytest.raises(ValueError):
        object_data(b'{"details":{"version":"1","version":"2"}}')
    with pytest.raises(ValueError):
        object_data(b"[]")
