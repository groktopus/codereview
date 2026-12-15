"""Check Git capabilities and locally required history without fetching."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INPUTS = "scripts/status-evidence.inputs.v1.json"


def observation_revision() -> str:
    try:
        data = json.loads((ROOT / INPUTS).read_text(encoding="utf-8"))
        revision = data["observation"]["revision"]
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ValueError(
            f"Cannot read observation.revision from {INPUTS}. Restore the checked-in file ({error})."
        ) from error
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", revision):
        raise ValueError(f"Invalid observation.revision in {INPUTS}. Restore the full 40-hex commit SHA.")
    return revision.lower()


def documentation_revisions() -> list[str]:
    # The documentation gate owns scope, syntax and attribution rules.
    search_path = sys.path.copy()
    original = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        from check_docs_truth import _sha_reference_records
    finally:
        sys.path[:] = search_path
        sys.dont_write_bytecode = original

    manifest = ROOT / "scripts/documentation-sha-references.v1.json"
    try:
        records = _sha_reference_records(manifest)
        revisions = sorted(
            key.split(":", 1)[1]
            for key, record in records.items()
            if record["kind"] == "commit" and record["scope"] in {"local", "historical-local"}
        )
        if not revisions:
            raise ValueError("no local documentation commits declared")
        return revisions
    except (OSError, ValueError, TypeError) as error:
        raise ValueError(f"Check {manifest.name}: {error}") from error


def git(*args: str, stdin: str = "") -> subprocess.CompletedProcess[bytes]:
    # Ignore inherited repository overrides and trace destinations. Deny all transports.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["GIT_ALLOW_PROTOCOL"] = ""
    return subprocess.run(
        ["git", "--no-lazy-fetch", *args],
        cwd=ROOT,
        env=env,
        input=stdin.encode("ascii"),
        capture_output=True,
        check=False,
        timeout=30,
    )


def main() -> int:
    try:
        revision = observation_revision()
        docs = documentation_revisions()
    except ValueError as error:
        print(error, file=sys.stderr)
        revision = None

    try:
        if git("--version").returncode:
            print("Git rejected --no-lazy-fetch. Upgrade Git. Skipping the local commit check.", file=sys.stderr)
            return 1
        print("Git supports --no-lazy-fetch.", flush=True)
        if revision is None:
            return 1
        result = git(
            "--no-replace-objects",
            "--git-dir=.git",
            "cat-file",
            "--batch-check=%(objectname) %(objecttype)",
            stdin="\n".join([revision, *docs]) + "\n",
        )
    except subprocess.TimeoutExpired:
        print("Git timed out. Check local repository access.", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"Cannot run Git ({error}). Install Git and check PATH.", file=sys.stderr)
        return 1

    if result.returncode:
        print(f"Cannot inspect {revision}. Check that {ROOT} is a readable Git checkout.", file=sys.stderr)
        return 1
    lines = result.stdout.splitlines()
    failures = []
    for index, oid in enumerate([revision, *docs]):
        kind = "Documentation" if index else "Status evidence"
        line = lines[index] if index < len(lines) else b""
        if line == f"{oid} missing".encode():
            failures.append(f"{kind} commit {oid} is missing locally.")
        elif not (line.startswith(oid.encode()) and re.fullmatch(rb"[0-9a-f]{40} commit", line)):
            failures.append(f"{kind} reference {oid} is not a commit or is ambiguous.")
    if failures or len(lines) != len(docs) + 1:
        for failure in failures:
            print(failure, file=sys.stderr)
        print(
            "Check Git output and fetch full history for all upstream branches. See CONTRIBUTING.md.", file=sys.stderr
        )
        return 1
    print(f"Status evidence commit {revision} and {len(docs)} documentation references are available locally.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
