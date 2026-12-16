"""Exercise the contributor diagnostic in a disposable checkout."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_contributor_git.py"


@pytest.fixture
def inputs(tmp_path: Path) -> Path:
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for script in (SCRIPT.name, "check_docs_truth.py", "check_relative_links.py"):
        shutil.copyfile(SCRIPT.with_name(script), scripts / script)
    write_manifest(scripts, ["a" * 40])
    return scripts / "status-evidence.inputs.v1.json"


def run_check(inputs: Path, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", "-S", str(inputs.with_name(SCRIPT.name))],
        cwd=inputs.parent.parent.parent,
        env=os.environ | env,
        capture_output=True,
        text=True,
        check=False,
    )


def write_manifest(scripts: Path, revisions: list[str]) -> None:
    local = {"kind": "commit", "repository": "groktopus/codereview", "scope": "local", "evidence": "test"}
    records = [{**local, "value": rev} for rev in revisions]
    records.append(
        {
            "kind": "commit",
            "repository": "magnus919/SlopSearX",
            "scope": "foreign-target",
            "value": "f" * 40,
            "evidence": "fixture",
        }
    )
    data = {"schema_version": "documentation-sha-references.v1", "references": records}
    (scripts / "documentation-sha-references.v1.json").write_text(json.dumps(data), encoding="utf-8")


def set_revision(inputs: Path, revision: str) -> None:
    data = {"schema_version": "status-evidence-inputs.v1", "observation": {"revision": revision}}
    inputs.write_text(json.dumps(data), encoding="utf-8")


def git(root: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return subprocess.run(
        ["git", *args], cwd=root, env=env, input="", capture_output=True, text=True, check=True
    ).stdout.strip()


def test_exact_local_commit_and_missing_history(inputs: Path, tmp_path: Path) -> None:
    git(tmp_path, "init", "-q")
    tree = git(tmp_path, "mktree")
    commit = git(
        tmp_path, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit-tree", tree, "-m", "test"
    )
    set_revision(inputs, commit.upper())
    write_manifest(inputs.parent, [commit[:12]])
    before = {p: p.stat().st_mtime_ns for p in tmp_path.rglob("*")}
    result = run_check(inputs, GIT_DIR=str(tmp_path / "wrong"))
    assert result.returncode == 0, result.stderr
    assert "--no-lazy-fetch" in result.stdout and commit in result.stdout
    assert before == {p: p.stat().st_mtime_ns for p in tmp_path.rglob("*")}

    for invalid in ["b" * 40, tree]:
        write_manifest(inputs.parent, [commit, invalid])
        result = run_check(inputs)
        assert result.returncode == 1 and invalid in result.stderr
        assert "documentation" in result.stderr.lower()
    write_manifest(inputs.parent, [commit])
    set_revision(inputs, tree)
    result = run_check(inputs)
    assert result.returncode != 0
    assert tree in result.stderr and "not a commit" in result.stderr

    missing = "a" * 40
    set_revision(inputs, missing)
    result = run_check(inputs)
    assert result.returncode != 0
    assert missing in result.stderr and "full history" in result.stderr


@pytest.mark.parametrize(
    "content", [None, "{", "[]", "{}", '{"observation":{"revision":12}}', '{"observation":{"revision":"HEAD"}}']
)
def test_bad_inputs(inputs: Path, content: str | None) -> None:
    if content is not None:
        inputs.write_text(content, encoding="utf-8")
    result = run_check(inputs)
    assert result.returncode != 0
    assert inputs.name in result.stderr and "observation.revision" in result.stderr
    assert "Traceback" not in result.stderr


def test_no_checkout(inputs: Path) -> None:
    set_revision(inputs, "b" * 40)
    result = run_check(inputs)
    assert result.returncode != 0
    assert "readable Git checkout" in result.stderr


def test_missing_or_unsupported_git_never_falls_back(inputs: Path, tmp_path: Path) -> None:
    set_revision(inputs, "c" * 40)
    result = run_check(inputs, PATH=str(tmp_path))
    assert result.returncode != 0
    assert "Install Git" in result.stderr

    stub = tmp_path / "git"
    stub.write_text('#!/bin/sh\necho "$@" >> calls\nexit 129\n', encoding="utf-8")
    stub.chmod(0o755)
    result = run_check(inputs, PATH=str(tmp_path))
    assert result.returncode != 0
    assert "--no-lazy-fetch" in result.stderr and "Upgrade Git" in result.stderr
    assert (tmp_path / "calls").read_text().splitlines() == ["--no-lazy-fetch --version"]


def test_lookup_disables_fetch_and_transports(inputs: Path, tmp_path: Path) -> None:
    revision = "d" * 40
    set_revision(inputs, revision)
    stub = tmp_path / "git"
    stub.write_text(
        """#!/bin/sh
[ "$*" = "--no-lazy-fetch --version" ] && exit 0
[ "$1" = "--no-lazy-fetch" ] || exit 1
[ "${GIT_ALLOW_PROTOCOL-unset}" = "" ] || exit 1
read -r oid
echo "$oid missing"
""",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    result = run_check(inputs, PATH=str(tmp_path), GIT_ALLOW_PROTOCOL="https")
    assert result.returncode != 0
    assert f"{revision} is missing locally" in result.stderr


@pytest.mark.parametrize("body", ["{", "{}", '{"schema_version":"documentation-sha-references.v1","references":[]}'])
def test_broken_manifest_is_not_a_pass(inputs: Path, body: str) -> None:
    set_revision(inputs, "d" * 40)
    inputs.with_name("documentation-sha-references.v1.json").write_text(body, encoding="utf-8")
    result = run_check(inputs)
    assert result.returncode == 1
    assert "documentation-sha-references.v1.json" in result.stderr
    assert "Traceback" not in result.stderr
