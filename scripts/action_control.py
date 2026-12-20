"""Generate a fresh, inert receipt for CI's positive and negative composite action checks."""

import os
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pkgwall.domain import POLICY, Claims, Receipt, signed
from pkgwall.locks import fingerprint, plan, sha
from tests.test_inputs import python_folder


def sample(directory: Path) -> tuple[dict[str, str], Receipt, Ed25519PrivateKey]:
    python_folder(directory)
    digest = fingerprint(plan(directory, "pip"))
    key = Ed25519PrivateKey.generate()
    env = {
        "WALL_PIN": key.public_key().public_bytes_raw().hex(),
        "WALL_POLICY": sha(b"policy"),
        "WALL_TENANT": "ci",
        "WALL_PROJECT": "demo",
        "WALL_GENERATION": "fixture",
    }
    now = int(time.time())
    grant = signed(
        key,
        Claims(
            tenant="ci",
            project="demo",
            reviewer="checker",
            curator="submitter",
            exception=None,
            policy=env["WALL_POLICY"],
            generation="fixture",
            issued=now,
            expires=now + 600,
            plan=digest,
            ruleset=POLICY,
            snapshot=digest,
            reference=digest,
        ),
    )
    return env, grant, key


def main() -> None:
    env, grant, _ = sample(Path("bundle"))
    with Path("receipt.json").open("x", encoding="utf-8") as output:
        output.write(grant.model_dump_json())
    with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8") as fp:
        for key, value in env.items():
            print(f"{key}={value}", file=fp)


if __name__ == "__main__":
    main()
