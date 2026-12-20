"""Resolve deterministic install inputs without contacting registries or loading code."""

from __future__ import annotations

import ast
import base64
import hashlib
import io
import json
import re
import sys
import sysconfig
import tarfile
import zlib
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version
from pydantic import BaseModel, ConfigDict, Field

Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Identifier = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_.-]{1,96}$")]
Manager = Literal["pip", "uv", "npm"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Artifact(Strict):
    ecosystem: Literal["pypi", "npm"]
    name: str = Field(min_length=1, max_length=220)
    version: str = Field(min_length=1, max_length=128)
    source: str = Field(min_length=1, max_length=1024)
    location: str = Field(min_length=1, max_length=1024)
    sha256: Digest
    integrity: str = Field(max_length=128)
    cues: list[str] = Field(max_length=8)


class Plan(Strict):
    manager: Manager
    platform: Identifier
    lock: Digest
    manifest: Digest | None
    items: list[Artifact] = Field(min_length=1, max_length=3500)


def target() -> str:
    return f"{sysconfig.get_platform()}-py{sys.version_info.major}{sys.version_info.minor}"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(item: object) -> bytes:
    return json.dumps(item, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def fingerprint(plan: Plan) -> str:
    return sha(canonical(plan.model_dump()))


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate JSON key")
    return dict(pairs)


def object_data(raw: bytes) -> dict[str, Any]:
    obj = json.loads(raw.decode("utf8"), object_pairs_hook=unique)
    if not isinstance(obj, dict):
        raise ValueError("object required")
    return obj


def read(path: Path, bound: int = 8_388_608) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError("regular local file required")
    with path.open("rb") as handle:
        data = handle.read(bound + 1)
    if len(data) > bound:
        raise ValueError("file too large")
    return data


def setup_cues(raw: bytes) -> list[str]:
    """Static syntax review of a proposed Python build script. No imports from the file."""
    if len(raw) > 131072:
        return ["unreadable_build"]
    try:
        tree = ast.parse(raw.decode("utf8"))
    except (SyntaxError, ValueError, RecursionError):
        return ["unreadable_build"]
    results = {"source_build"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            name = (
                fn.id
                if isinstance(fn, ast.Name)
                else fn.attr
                if isinstance(fn, ast.Attribute)
                else ""
            )
            if name in {"system", "Popen", "run", "exec", "eval", "popen", "check_call"}:
                results.add("shell_build")
            if name in {"connect", "urlopen", "get", "post", "request", "urlretrieve"}:
                results.add("network_build")
    return sorted(results)


def hooks(manifest: dict[str, Any]) -> list[str]:
    scripts = manifest.get("scripts", {})
    if not isinstance(scripts, dict):
        raise ValueError("unrecognized scripts")
    flags = set()
    for key in (
        "preinstall",
        "install",
        "postinstall",
        "prepare",
        "prepublish",
        "preprepare",
        "postprepare",
    ):
        if key not in scripts:
            continue
        code = scripts[key]
        if not isinstance(code, str):
            raise ValueError("script must be text")
        flags.add("lifecycle")
        if re.search(r"(?i)\b(curl|wget|fetch|https?|net)\b", code):
            flags.add("network_install")
        if re.search(r"(?i)\b(sh|bash|pwsh|powershell|cmd|exec|spawn)\b", code):
            flags.add("shell_install")
    return sorted(flags)


def npm_identity(path: str, entry: dict[str, Any]) -> tuple[str, str, str, str]:
    parts = path.split("node_modules/")
    if parts[0] or len(parts) < 2 or any(not s.endswith("/") for s in parts[1:-1]):
        raise ValueError("unsupported package location")
    for part in parts[1:]:
        if not re.fullmatch(r"(?:@[a-z0-9_.-]+/)?[a-z0-9_][a-z0-9_.-]*", part.removesuffix("/")):
            raise ValueError("unsupported package name")
    name = parts[-1]
    version = entry.get("version")
    url = entry.get("resolved")
    integrity = entry.get("integrity")
    if entry.get("link") or entry.get("inBundle") or "name" in entry and entry["name"] != name:
        raise ValueError("link, bundle or alias")
    if not isinstance(version, str) or not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][a-zA-Z0-9.+-]+)?", version
    ):
        raise ValueError("pinned npm version required")
    expected = f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz"
    if (
        not isinstance(url, str)
        or url != expected
        or urlsplit(url).hostname != "registry.npmjs.org"
    ):
        raise ValueError("unapproved npm registry or path")
    if not isinstance(integrity, str) or not integrity.startswith("sha512-"):
        raise ValueError("sha512 required")
    value = base64.b64decode(integrity[7:], validate=True)
    if len(value) != 64 or base64.b64encode(value).decode() != integrity[7:]:
        raise ValueError("invalid archive digest")
    return name, version, url, integrity


def archive_manifest(raw: bytes) -> dict[str, Any]:
    # Stream without extraction. Bound both decompression and entry count.
    import gzip

    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        data = stream.read(32 * 1024 * 1024 + 1)
    if len(data) > 32 * 1024 * 1024:
        raise ValueError("archive expansion exceeds policy")
    manifest = None
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for i, member in enumerate(archive):
            if (
                i >= 5000
                or not (member.isfile() or member.isdir())
                or ".." in member.name.split("/")
                or not member.name.startswith("package/")
            ):
                raise ValueError("unexpected archive entry")
            if member.name == "package/package.json":
                if manifest is not None or member.size > 512000:
                    raise ValueError("ambiguous manifest")
                stream_file = archive.extractfile(member)
                if stream_file is None:
                    raise ValueError("missing manifest")
                manifest = object_data(stream_file.read())
    if manifest is None:
        raise ValueError("missing archive metadata")
    return manifest


def npm_plan(folder: Path) -> Plan:
    lock = read(folder / "package-lock.json")
    manifest = read(folder / "package.json", 512000)
    root = object_data(manifest)
    doc = object_data(lock)
    packages = doc.get("packages")
    if (
        doc.get("lockfileVersion") != 3
        or not isinstance(packages, dict)
        or not isinstance(packages.get(""), dict)
        or len(packages) > 3501
    ):
        raise ValueError("require a v3 npm lock")
    if any(
        k in root for k in ("workspaces", "overrides", "bundleDependencies", "bundledDependencies")
    ):
        raise ValueError("unsupported root resolution options")
    for group in ("dependencies", "optionalDependencies", "devDependencies", "peerDependencies"):
        values = root.get(group, {})
        if not isinstance(values, dict) or values != packages[""].get(group, {}):
            raise ValueError("manifest differs from lock")
        for name, spec in values.items():
            if (
                not isinstance(spec, str)
                or not re.fullmatch(r"[0-9a-zA-Z.*+~^><=| -]+", spec)
                or "node_modules/" + name not in packages
            ):
                raise ValueError("unsupported root dependency")
    items = []
    for path, entry in sorted(packages.items()):
        if not path:
            continue
        if not isinstance(entry, dict):
            raise ValueError("bad entry")
        for group in (
            "dependencies",
            "optionalDependencies",
            "devDependencies",
            "peerDependencies",
        ):
            specs = entry.get(group, {})
            if not isinstance(specs, dict) or any(
                not isinstance(s, str) or not re.fullmatch(r"[0-9a-zA-Z.*+~^><=| -]+", s)
                for s in specs.values()
            ):
                raise ValueError("unsupported transitive resolution")
        name, version, url, integrity = npm_identity(path, entry)
        digest = base64.b64decode(integrity[7:])
        data = read(folder / "archives" / (sha(digest) + ".tgz"), 32 * 1024 * 1024)
        if hashlib.sha512(data).digest() != digest:
            raise ValueError("archive drift")
        try:
            meta = archive_manifest(data)
        except (tarfile.TarError, EOFError, zlib.error) as exc:
            raise ValueError("invalid package archive") from exc
        if meta.get("name") != name or meta.get("version") != version:
            raise ValueError("manifest identity differs")
        cues = set(hooks(meta) + hooks(root))
        if entry.get("hasInstallScript"):
            cues.add("lifecycle")
        items.append(
            Artifact(
                ecosystem="npm",
                name=name,
                version=version,
                source=url,
                location=path,
                sha256=sha(data),
                integrity=integrity,
                cues=sorted(cues),
            )
        )
    return Plan(
        manager="npm", platform=target(), lock=sha(lock), manifest=sha(manifest), items=items
    )


def python_plan(folder: Path, manager: Literal["pip", "uv"]) -> Plan:
    raw = read(folder / "requirements.txt")
    if (folder / "setup.py").exists():
        raise ValueError("source installation excluded")
    pins: dict[str, tuple[str, str]] = {}
    for line in raw.decode("ascii").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        row = re.fullmatch(
            r"([A-Za-z0-9_.-]+)==([a-zA-Z0-9.+!-]+) +--hash=sha256:([0-9a-f]{64})", line
        )
        if not row:
            raise ValueError("one exact pin and SHA-256 per line required")
        name = canonicalize_name(row[1], validate=True)
        if name in pins or len(pins) >= 3500:
            raise ValueError("duplicate or oversized lock")
        pins[name] = (str(Version(row[2])), row[3])
    items = []
    for path in sorted((folder / "archives").iterdir()):
        package, ver, _, tags = parse_wheel_filename(path.name)
        value = sha(read(path, 128 * 1024 * 1024))
        if pins.pop(package, None) != (str(ver), value):
            raise ValueError("unapproved archive")
        items.append(
            Artifact(
                ecosystem="pypi",
                name=package,
                version=str(ver),
                source="https://pypi.org/simple/" + package + "/",
                location=path.name,
                sha256=value,
                integrity="sha256:" + value,
                cues=[],
            )
        )
    if pins:
        raise ValueError("missing pinned file")
    return Plan(manager=manager, platform=target(), lock=sha(raw), manifest=None, items=items)


def plan(folder: Path, manager: Manager) -> Plan:
    if any(p.is_symlink() or p.is_junction() for p in (folder, folder / "archives")):
        raise ValueError("indirect folder")
    total = 0
    for index, file in enumerate((folder / "archives").iterdir()):
        if index >= 3500 or not file.is_file() or file.is_symlink():
            raise ValueError("unsupported archive set")
        total += file.stat().st_size
        if total > 1024**3:
            raise ValueError("bundle too large")
    if manager == "npm":
        return npm_plan(folder)
    if manager not in ("pip", "uv"):
        raise ValueError("unsupported manager")
    return python_plan(folder, manager)
