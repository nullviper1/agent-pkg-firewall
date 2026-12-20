"""Fetch only two digest-pinned public positive controls outside the checkout."""

import argparse
import base64
import hashlib
from pathlib import Path
from urllib.parse import urlparse

import httpx

from pkgwall.locks import canonical, plan, sha

WHEEL = "packaging-26.2-py3-none-any.whl"
WHEEL_HASH = "5fc45236b9446107ff2415ce77c807cee2862cb6fac22b8a73826d0693b0980e"
TAR = "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz"
TAR_HASH = "7b75c1057198cf97696909a9bee176c9c5e9bcb5b03bf3ecef2f484defadd51e"


def prepare(folder: Path) -> None:
    if folder.resolve().is_relative_to(Path(__file__).resolve().parents[1]):
        raise ValueError("use a fresh directory outside the checkout")
    with httpx.Client(timeout=40, trust_env=False) as web:
        metadata = web.get("https://pypi.org/pypi/packaging/26.2/json").raise_for_status().json()
        (url,) = [record["url"] for record in metadata["urls"] if record["filename"] == WHEEL]
        if urlparse(url).scheme != "https" or urlparse(url).netloc != "files.pythonhosted.org":
            raise ValueError("unexpected wheel source")
        wheel = web.get(url).raise_for_status().content
        archive = web.get(TAR).raise_for_status().content
    if sha(wheel) != WHEEL_HASH or sha(archive) != TAR_HASH:
        raise ValueError("control digest mismatch")
    folder.mkdir()
    py = folder / "python"
    node = folder / "node"
    for root in (py, node):
        (root / "archives").mkdir(parents=True)
    (py / "archives" / WHEEL).write_bytes(wheel)
    (py / "requirements.txt").write_bytes(f"packaging==26.2 --hash=sha256:{WHEEL_HASH}\n".encode())
    digest = hashlib.sha512(archive).digest()
    (node / "archives" / (sha(digest) + ".tgz")).write_bytes(archive)
    meta = {"name": "demo", "version": "1.0.0"}
    root_record = {**meta, "dependencies": {"is-number": "7.0.0"}}
    (node / "package.json").write_bytes(canonical({**root_record, "private": True}))
    entry = {
        "version": "7.0.0",
        "resolved": TAR,
        "integrity": "sha512-" + base64.b64encode(digest).decode(),
        "license": "MIT",
        "engines": {"node": ">=0.12.0"},
    }
    lock = {
        **meta,
        "lockfileVersion": 3,
        "requires": True,
        "packages": {"": root_record, "node_modules/is-number": entry},
    }
    (node / "package-lock.json").write_bytes(canonical(lock))
    plan(py, "pip")
    plan(node, "npm")
    print("Both public controls verified.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    prepare(parser.parse_args().folder)
