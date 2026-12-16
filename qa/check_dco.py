#!/usr/bin/env python3
"""Check that every commit in a range carries a Signed-off-by line for its author.

OWASP's Project Policy requires a contributor agreement and names the DCO as the
recommended one: "Projects must use OWASP's recommended contributor agreement, DCO
to ensure that all contributions are the original work of the contributor and/or
they have permission to contribute that code or change."
(https://owasp.org/www-policy/operational/projects, Contributor Agreement.)

This runs in the `dco` workflow on every pull request. It lives here as a Python
file rather than as inline shell in the workflow for one reason: it is testable.
tests/test_check_dco.py builds throwaway git repositories and runs it against
them, so a change to the matching rule has to survive a test before it can start
rejecting somebody's pull request. The first draft of this check was inline bash
and had a defect no reading would have caught in CI: `git log --format=%B |
grep -q` dies of SIGPIPE under `set -o pipefail` when grep matches EARLY, so a
correctly signed commit failed the check.

Usage:
    python3 qa/check_dco.py --base BASE_SHA --head HEAD_SHA [--repo PATH] [--json]

Exit codes: 0 every commit signed off, 1 at least one missing, 2 bad usage or a
git command that failed.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass

DCO_URL = "https://developercertificate.org"


@dataclass
class CommitVerdict:
    sha: str
    subject: str
    author: str
    signed_off: bool


def _git(repo: str, *args: str) -> str:
    """Run one git command and return its stdout, or exit 2 saying what failed."""
    proc = subprocess.run(
        ["git", "-C", repo, *args],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(
            "git {} failed in {} (exit {}): {}\n".format(
                " ".join(args), repo, proc.returncode, proc.stderr.strip()
            )
        )
        raise SystemExit(2)
    return proc.stdout


def commits_in_range(repo: str, base: str, head: str) -> list[str]:
    """Non-merge commits in base..head.

    Merges are excluded deliberately: GitHub or the maintainer creates them, not
    the contributor, so they carry no sign-off and cannot be expected to.
    """
    out = _git(repo, "rev-list", "--no-merges", f"{base}..{head}")
    return [line for line in out.split() if line]


def is_signed_off(message: str, author: str) -> bool:
    """Does this message carry a Signed-off-by trailer naming this author?

    The trailer has to name the AUTHOR. A sign-off by somebody else certifies
    nothing about the person who wrote the commit, which is the whole point of
    the certificate. Matching is case-insensitive on the trailer key and on the
    address, because git itself treats addresses case-insensitively, and
    whitespace around the parts is tolerated because editors introduce it.
    """
    wanted = re.sub(r"\s+", " ", author).strip().casefold()
    for line in message.splitlines():
        stripped = line.strip()
        if not stripped.casefold().startswith("signed-off-by:"):
            continue
        value = stripped.split(":", 1)[1]
        if re.sub(r"\s+", " ", value).strip().casefold() == wanted:
            return True
    return False


def check(repo: str, base: str, head: str) -> list[CommitVerdict]:
    verdicts: list[CommitVerdict] = []
    for sha in commits_in_range(repo, base, head):
        subject = _git(repo, "log", "-1", "--format=%s", sha).strip()
        author = _git(repo, "log", "-1", "--format=%an <%ae>", sha).strip()
        message = _git(repo, "log", "-1", "--format=%B", sha)
        verdicts.append(
            CommitVerdict(
                sha=sha,
                subject=subject,
                author=author,
                signed_off=is_signed_off(message, author),
            )
        )
    return verdicts


def guidance(base: str) -> str:
    return (
        f"\nThe Developer Certificate of Origin ({DCO_URL}) says you wrote the change\n"
        "or have the right to submit it. Adding the trailer is how you say so.\n"
        "\n"
        "For the most recent commit:\n"
        "\n"
        "    git commit --amend -s\n"
        "    git push --force-with-lease\n"
        "\n"
        "For several commits:\n"
        "\n"
        f"    git rebase --signoff {base}\n"
        "    git push --force-with-lease\n"
        "\n"
        "Use `git commit -s` from now on and it is automatic.\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="check_dco.py",
        description="Every commit in a range carries a Signed-off-by line for its author.",
    )
    parser.add_argument("--base", required=True, help="the base commit of the range")
    parser.add_argument("--head", required=True, help="the head commit of the range")
    parser.add_argument("--repo", default=".", help="the repository to read (default: .)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        # argparse exits 2 on a bad call and has already printed its usage, which
        # is what a caller needs to correct it. Keep that code.
        raise

    # An empty SHA is what a non-pull-request event expands to: `workflow_dispatch`
    # has no github.event.pull_request, so both inputs arrive as empty strings. That
    # is not a failure, it is an event with no range to check. Without this the
    # script would hand `..` to git rev-list and exit 2 on a manual run.
    if not args.base.strip() or not args.head.strip():
        print("No pull request range in this event; nothing to check.")
        return 0

    verdicts = check(args.repo, args.base, args.head)
    missing = [v for v in verdicts if not v.signed_off]

    if args.json:
        print(
            json.dumps(
                {
                    "base": args.base,
                    "head": args.head,
                    "commits": [asdict(v) for v in verdicts],
                    "missing": len(missing),
                },
                indent=2,
            )
        )
        return 1 if missing else 0

    if not verdicts:
        print("No non-merge commits in this range; nothing to check.")
        return 0

    for v in verdicts:
        mark = "ok     " if v.signed_off else "MISSING"
        print(f"{mark} {v.sha[:8]} {v.subject}")
        if not v.signed_off:
            print(f"        author: {v.author}")

    if missing:
        print(
            f"\n{len(missing)} commit(s) have no Signed-off-by line matching their author."
        )
        print(guidance(args.base))
        return 1

    print(f"\nAll {len(verdicts)} commit(s) are signed off.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
