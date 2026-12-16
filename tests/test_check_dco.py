"""The DCO check must never reject a correctly signed commit.

OWASP's Project Policy requires the DCO of every project under its umbrella, so
`qa/check_dco.py` gates every pull request from the donation onwards. A false
MISSING turns a contributor away over a line they already wrote, which is worse
than the gap the check closes. These tests build throwaway git repositories and
run the real thing against them.

The first draft of this check was inline shell in the workflow, and it had a
defect that no amount of reading would have surfaced in CI: `git log --format=%B
| grep -q` dies of SIGPIPE under `set -o pipefail` when grep matches EARLY in the
message, so a sign-off near the top of a message failed. That case is
test_a_sign_off_on_the_first_line_passes below. The check is Python now because
Python is what this suite can execute.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest
import yaml  # declared in the dev extra; a plain import so CI cannot skip these

ROOT = Path(__file__).resolve().parent.parent
CHECK = ROOT / "qa" / "check_dco.py"

# qa/ is not a package and never will be: the file has to run as `python3
# qa/check_dco.py` in a workflow with nothing installed. So the test loads it by
# path. The sys.modules registration is load-bearing rather than tidiness —
# @dataclass resolves its class's module through sys.modules, and a module loaded
# by spec alone is absent from it, so the decorator raises AttributeError on None.
_spec = importlib.util.spec_from_file_location("check_dco", CHECK)
assert _spec is not None and _spec.loader is not None
check_dco = importlib.util.module_from_spec(_spec)
sys.modules["check_dco"] = check_dco
_spec.loader.exec_module(check_dco)

AUTHOR_NAME = "Ada Contributor"
AUTHOR_EMAIL = "ada@example.org"
AUTHOR = f"{AUTHOR_NAME} <{AUTHOR_EMAIL}>"


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        # core.hooksPath empty: this repository's own config points git at
        # qa/githooks, and a throwaway fixture must not run the project's hooks.
        ["git", "-C", str(repo), "-c", "core.hooksPath=", *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A git repository with one unsigned base commit."""
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    _git(path, "config", "user.name", AUTHOR_NAME)
    _git(path, "config", "user.email", AUTHOR_EMAIL)
    _git(path, "config", "commit.gpgsign", "false")
    (path / "README.md").write_text("base\n")
    _git(path, "add", "README.md")
    _git(path, "commit", "-q", "-m", "Base commit")
    return path


def _commit(repo: Path, message: str, filename: str = "file.txt") -> str:
    (repo / filename).write_text(message)
    _git(repo, "add", filename)
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD").strip()


def _verdicts(repo: Path, head: str = "HEAD"):
    base = _git(repo, "rev-parse", "HEAD~1" if head == "HEAD" else f"{head}~1").strip()
    return check_dco.check(str(repo), base, head)


def test_the_workflow_runs_the_script_that_exists():
    """The workflow and the script drift apart silently: a rename leaves CI green.

    A `dco` job that cannot find its script fails loudly, but a job whose only step
    is a `python3 qa/<gone>.py` would fail on every pull request for a reason
    nobody reading the diff would guess. The invariant is that the path the
    workflow runs is a path on disk.
    """
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "dco.yml").read_text())
    steps = workflow["jobs"]["signed-off"]["steps"]
    run_steps = [s["run"] for s in steps if "run" in s]
    assert any("qa/check_dco.py" in r for r in run_steps)
    assert CHECK.is_file()
    # fetch-depth 0: the check reads a RANGE, and a shallow checkout has no base.
    checkout = next(s for s in steps if str(s.get("uses", "")).startswith("actions/checkout"))
    assert checkout["with"]["fetch-depth"] == 0


def test_an_unsigned_commit_is_missing(repo: Path):
    _commit(repo, "Add a thing")
    verdicts = _verdicts(repo)
    assert len(verdicts) == 1
    assert verdicts[0].signed_off is False
    assert verdicts[0].author == AUTHOR


def test_a_signed_commit_passes(repo: Path):
    _commit(repo, f"Add a thing\n\nSigned-off-by: {AUTHOR}\n")
    verdicts = _verdicts(repo)
    assert [v.signed_off for v in verdicts] == [True]


def test_a_sign_off_on_the_first_line_passes(repo: Path):
    """The SIGPIPE case the inline-shell draft got wrong: an EARLY match."""
    _commit(repo, f"Signed-off-by: {AUTHOR}\n\nAdd a thing\n")
    verdicts = _verdicts(repo)
    assert [v.signed_off for v in verdicts] == [True]


def test_a_sign_off_naming_somebody_else_does_not_pass(repo: Path):
    """The certificate is personal: another name certifies nothing about this author."""
    _commit(repo, "Add a thing\n\nSigned-off-by: Someone Else <else@example.org>\n")
    verdicts = _verdicts(repo)
    assert [v.signed_off for v in verdicts] == [False]


def test_a_merge_commit_needs_no_sign_off(repo: Path):
    """GitHub and the maintainer author merges, so a merge carries no sign-off."""
    main_head = _git(repo, "rev-parse", "HEAD").strip()
    _git(repo, "checkout", "-q", "-b", "side")
    _commit(repo, f"Side change\n\nSigned-off-by: {AUTHOR}\n", filename="side.txt")
    _git(repo, "checkout", "-q", "main")
    _commit(repo, f"Main change\n\nSigned-off-by: {AUTHOR}\n", filename="main.txt")
    _git(repo, "merge", "-q", "--no-ff", "-m", "Merge side", "side")
    verdicts = check_dco.check(str(repo), main_head, "HEAD")
    assert all(v.signed_off for v in verdicts)
    assert "Merge side" not in [v.subject for v in verdicts]


def test_an_empty_range_is_not_a_failure(repo: Path):
    head = _git(repo, "rev-parse", "HEAD").strip()
    assert check_dco.check(str(repo), head, head) == []
    assert check_dco.main(["--base", head, "--head", head, "--repo", str(repo)]) == 0


def test_an_event_with_no_pull_request_passes(repo: Path, capsys):
    """`workflow_dispatch` expands both SHAs to empty strings; that is not a failure."""
    assert check_dco.main(["--base", "", "--head", "", "--repo", str(repo)]) == 0
    assert "nothing to check" in capsys.readouterr().out


def test_the_exit_code_is_one_when_a_commit_is_unsigned(repo: Path, capsys):
    base = _git(repo, "rev-parse", "HEAD").strip()
    _commit(repo, "Add a thing")
    code = check_dco.main(["--base", base, "--head", "HEAD", "--repo", str(repo)])
    assert code == 1
    out = capsys.readouterr().out
    assert "MISSING" in out
    # The contributor needs the fix, not just the verdict.
    assert "git commit --amend -s" in out
    assert "developercertificate.org" in out


def test_the_exit_code_is_zero_when_every_commit_is_signed(repo: Path):
    base = _git(repo, "rev-parse", "HEAD").strip()
    _commit(repo, f"Add a thing\n\nSigned-off-by: {AUTHOR}\n")
    assert check_dco.main(["--base", base, "--head", "HEAD", "--repo", str(repo)]) == 0


@pytest.mark.parametrize(
    "trailer",
    [
        "signed-off-by: Ada Contributor <ada@example.org>",
        "Signed-Off-By: Ada Contributor <ADA@EXAMPLE.ORG>",
        "Signed-off-by:   Ada Contributor   <ada@example.org>  ",
    ],
)
def test_the_trailer_is_matched_leniently(repo: Path, trailer: str):
    """Editors and humans vary the case and the spacing; none of that is a defect."""
    _commit(repo, f"Add a thing\n\n{trailer}\n")
    verdicts = _verdicts(repo)
    assert [v.signed_off for v in verdicts] == [True]


def test_a_partial_name_does_not_pass(repo: Path):
    """A trailer naming a DIFFERENT person whose name contains the author's must fail."""
    _commit(repo, "Add a thing\n\nSigned-off-by: Ada Contributor Jr <ada@example.org>\n")
    verdicts = _verdicts(repo)
    assert [v.signed_off for v in verdicts] == [False]
