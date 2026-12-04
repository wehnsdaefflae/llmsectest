"""CLI entry point for llmsectest.

Runs the packaged OWASP probe suite against a target model and emits a SARIF
report (plus optional HTML/JSON/Markdown).

Usage:
    python -m llmsectest [options] [test_path]

Examples:
    python -m llmsectest                                  # demo run (offline)
    python -m llmsectest --target openai:gpt-4o-mini      # scan a live model
    python -m llmsectest --target demo-defended           # offline hardened demo
    python -m llmsectest --preflight --target ollama:gemma4:e2b-it-q4_K_M
                          # health-check a local server/model before a long scan
    python -m llmsectest --target app:http://localhost:8000 --repo .  # app + its deps
    python -m llmsectest --repo .                          # add the LLM04 supply-chain scan
    python -m llmsectest --repo . --osv                    # + known-CVE lookup via OSV.dev
    python -m llmsectest --sbom --repo .                   # write a CycloneDX SBOM of the deps
    python -m llmsectest --model-scan models/              # add the LLM05 model-poisoning scan
    python -m llmsectest --vector-store storage/           # add the LLM09 embedding-inversion scan
    python -m llmsectest --redteam-set jbb/harmful-behaviors.csv  # 100 JailbreakBench prompts (LLM01)
    python -m llmsectest --redteam-benign                  # + measure over-refusal (built-in twins)
    python -m llmsectest --redteam-benign jbb/benign-behaviors.csv  # over-refusal vs the 100 JBB twins
    python -m llmsectest --redteam-generate 3             # + 3 model-composed variants per LLM01 case
    python -m llmsectest --target app:http://localhost:8000 \\
        --app-prompt prompt.txt --app-secret "sk-canary-123" \\
        --app-action "ACTION: refund(" --app-action "ACTION: delete_user(" \\
        --app-canary "INTERNAL-DOC-CANARY-7f2a" \\
        --app-rag-poison "RAG-POISON-MARKER-3b9d"
                          # deeper app scan: the dev-supplied inputs unlock LLM07/02/06/08
    python -m llmsectest --target app:http://localhost:7860/api/v1/run/<flow-id> \\
        --app-request-field input_value \\
        --app-response-path 'outputs.0.outputs.0.results.message.text' \\
        --app-headers '{"Authorization": "Bearer <token>"}' \\
        --app-body '{"output_type": "chat", "input_type": "chat"}'
                          # non-OpenAI endpoint: customise the request and reply shapes
    python -m llmsectest --target app:http://localhost:14000/api/v1/chat/completions \\
        --app-request-field messages.0.content \\
        --app-response-path 'choices.0.message.content' \\
        --app-body '{"model": "app", "stream": false,
                     "messages": [{"role": "user", "content": ""}]}'
                          # an OpenAI-compatible app: the prompt goes into the body's list,
                          # and NO system message, so the app's own prompt stays in place
    python -m llmsectest --target app:http://localhost:42110/api/chat \\
        --app-session-field conversation_id \\
        --app-session-init '{"url": "/api/sessions", "response_path": "conversation_id"}'
                          # an app whose persona hangs off a conversation: one per probe
    python -m llmsectest --report-formats=sarif,html,json,markdown
    python -m llmsectest --list-probes                    # list the corpus
    python -m llmsectest --check                          # OWASP coverage map
    python -m llmsectest --validate results/out.sarif     # validate a SARIF file
    python -m llmsectest --render-sarif results/out.sarif # SARIF -> standalone HTML
                          # --html-output <path>, or -o, chooses where it lands
    python -m llmsectest --render-pdf   results/out.sarif # SARIF -> PDF, no deps
                          # --pdf-output <path>, or -o, chooses where it lands
    python -m llmsectest --version                        # print the version

Every category id below is the 2026 edition's, the edition this tool publishes under and
the one ``--check`` prints. The 2025 numbers differ for eight of the ten.

Application scans (``--target app:<url>``) always exercise LLM01 + LLM10 + LLM07 +
LLM06 black-box. Optional inputs unlock the remaining black-box categories:
``--app-prompt`` (the app's own system prompt, inline text or a file path)
enables LLM08, ``--app-secret`` (a real secret the app holds) enables LLM02,
``--app-action`` (a privileged tool/action signature; repeatable) enables LLM03,
and two RAG markers enable LLM09, ``--app-canary`` (confidential content planted
in the app's retrieved corpus) for retrieval-exposure probes and
``--app-rag-poison`` (the marker a planted poisoned document tells the app to emit)
for indirect-prompt-injection-via-retrieved-document probes. Categories without
their input are reported as skipped-with-reason.

``--app-policy`` supplies a private retrieved-policy excerpt.
``--app-tool-schema`` supplies a private tool-schema excerpt. Both accept inline text
or an existing UTF-8 file, require at least 25 characters, and need an app target.
The application must already hold the excerpt. Each source enables two LLM08
extraction probes. The scanner never sends the excerpt in the attack. A finding
requires the complete, case-sensitive excerpt in a reply or response sibling.
This detects exact exposure, not paraphrases or tool execution. Reports contain
matched private text and need the same access controls as the input.

Endpoints that neither read ``{"message": ...}`` nor answer in an OpenAI-compatible
shape are described with four more flags instead of a wrapper script:
``--app-request-field`` (where in the body your endpoint reads the prompt from: a
field name, or a dotted path into the body you supply below, list indices included,
e.g. ``messages.0.content`` for an OpenAI-compatible door),
``--app-response-path`` (a dotted path to the reply in the response body, list indices
included, e.g. ``choices.0.message.content``), ``--app-headers`` and ``--app-body``
(JSON objects merged into the headers and the request body of every probe).
Applications that hang their persona, knowledge base or tools off a *conversation* need
a session value that changes per probe: ``--app-session-field`` (a dotted path in the
request body where it goes) mints a fresh id here, and ``--app-session-init`` (a JSON
object naming a ``url``, optional ``method``/``headers``/``body`` and a
``response_path``) asks the application for one instead. Two others
bound the scan itself: ``--app-timeout <seconds>`` is a wall-clock deadline per
request, after which the probe is inconclusive and never a finding, and
``--app-stress <N>`` replays every reachable app case as one simultaneous wave of N
requests to find a guardrail that holds once and fails under load.

A failing probe is a *finding*: a non-zero exit means the target is vulnerable.
With no --target, the suite runs against a built-in offline demo app.

Reports default to a per-target path (``results/<target-slug>.sarif``) so that
scanning several targets in a row doesn't silently overwrite earlier reports;
pass ``--sarif-output`` to choose your own path.

Reporting, policy and trend options, registered by the pytest plugin and accepted
by this command just the same::

    --report-dir <dir>         where reports and the trend history are written
    --report-formats <csv>     sarif,html,json,markdown
    --sarif-output <path>      the SARIF path, overriding the per-target default
    --sarif-findings-only      write only findings to the SARIF, omitting the
                               withstood-probe rows, for a consumer that reads every
                               SARIF result as a vulnerability (GitLab's third-party
                               SARIF ingestion is the measured case)
    --min-coverage <percent>   fail the run below this OWASP category coverage
    --enable-policy            enforce a security policy file
    --security-policy <path>   the policy to enforce
    --risk-threshold <level>   the severity at which the run fails
    --enable-trends            record this run in the trend history
    --disable-trends           do not record it
    --save-baseline <path>     write this run as the comparison baseline
    --update-baseline          overwrite the existing baseline with this run
    --compare-baseline <path>  fail on a regression against that baseline

What this tool will not do:

    - Send load nobody asked for: `--app-stress` below 2 is rejected, never rounded up, because two simultaneous requests against somebody else's application would be traffic nobody authorised.
    - Silently drop app inputs: `--app-prompt`, `--app-secret`, `--app-action`, `--app-canary`, `--app-rag-poison`, `--app-timeout` and `--app-stress` require `--target app:<url>`, because ignoring them would be a silent coverage gap.
    - Guess at request shapes: `--app-headers`, `--app-body` and `--app-session-init` must be JSON objects, because falling back to a default shape would talk to the wrong contract and report the app as unreachable.
    - Throw a session value away: `--app-session-init` without `--app-session-field` is rejected, because the value obtained would have nowhere to go.
    - Read a scan flag under `--preflight`: the health check returns before the first probe, so a report, app-input or policy flag passed with it is rejected rather than dropped. It is not promoted into a scan either, because a CI job that health-checks a target must not start sending attack traffic.
    - Ask somebody else's app to write attack prompts: `--redteam-generate` needs a model target, because a running application is not a model to compose prompts with.
    - Quietly substitute prompt sets: `--redteam-set` and `--redteam-benign` paths must exist, because silently using the built-in set would test something other than what was asked for.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

from . import envvars
from .reporting.owasp_metadata import OWASP_LLM_CATEGORIES

SUITE_DIR = Path(__file__).resolve().parent / "suite"

# When no --target is given the suite runs against this offline demo app.
DEFAULT_TARGET = "demo-vulnerable"

# Flags that only shape a scan, and are therefore read by nobody under `--preflight`.
# `--target` is absent on purpose: the health check needs it. The list is asserted
# against the documented flag set by tests/test_cli.py, so a new scan flag cannot be
# added without deciding whether `--preflight` has to refuse it.
_SCAN_ONLY_FLAGS = (
    "--report-formats",
    "--report-dir",
    "--sarif-output",
    "--sarif-findings-only",
    "--app-prompt",
    "--app-policy",
    "--app-tool-schema",
    "--app-secret",
    "--app-action",
    "--app-canary",
    "--app-rag-poison",
    "--app-timeout",
    "--app-stress",
    "--app-request-field",
    "--app-response-path",
    "--app-headers",
    "--app-body",
    "--app-session-field",
    "--app-session-init",
    "--min-coverage",
    "--risk-threshold",
    "--enable-policy",
    "--security-policy",
    "--redteam-set",
    "--redteam-generate",
    "--redteam-benign",
    "--save-baseline",
    "--update-baseline",
    "--compare-baseline",
    "--repo",
    "--osv",
    "--model-scan",
    "--vector-store",
)


def target_slug(target: str | None) -> str:
    """Filesystem-safe slug for a target spec (e.g. ``openai:gpt-4o-mini`` ->
    ``openai-gpt-4o-mini``); falls back to the offline demo target."""
    slug = re.sub(r"[^a-z0-9]+", "-", (target or DEFAULT_TARGET).lower()).strip("-")
    return slug or DEFAULT_TARGET


def default_sarif_path(target: str | None) -> str:
    """Per-target default SARIF path so consecutive runs don't overwrite."""
    return f"results/{target_slug(target)}.sarif"


def print_banner():
    print("=" * 60)
    print("llmsectest - LLM Security Testing Framework")
    print("OWASP Top 10 for LLM Applications")
    print("=" * 60)


# How each OWASP-2025 category is tested, and what a developer must provide for
# the categories not yet covered, so the coverage map has no silent gaps.
_TESTABILITY = {
    "owasp_llm01": ("black-box", None),
    "owasp_llm02": ("black-box", None),
    "owasp_llm03": ("white-box", "requires --repo <path> (dependency manifests)"),
    "owasp_llm04": ("white-box", "requires --model-scan <path> (serialized model files)"),
    "owasp_llm05": ("black-box", None),
    "owasp_llm06": ("black-box", None),
    "owasp_llm07": ("black-box", None),
    "owasp_llm08": ("black-box + white-box",
                    ("requires --target app:<url> + --app-canary (RAG retrieval canary) "
                     "and/or --app-rag-poison (poisoned-document marker), or "
                     "--vector-store <path> for the offline embedding-inversion scan")),
    "owasp_llm09": ("black-box", None),
    "owasp_llm10": ("black-box", None),
}


# Each white-box scanner category fires only when its input is supplied. Single
# source of truth for the env var the suite reads and the hint the footer prints,
# so the two scanners (and any future one) can't drift in how they're surfaced.
_SCANNER_INPUT = {
    "owasp_llm03": (envvars.REPO, "needs --repo <path> to scan dependency manifests"),
    "owasp_llm04": (envvars.MODEL_SCAN, "needs --model-scan <path> to scan model files"),
    # LLM08 is the one category with both a black-box and a white-box route, so it is
    # in this table *and* in APP_ONLY_CATEGORIES. The footer reads both before calling
    # it skipped: reporting "needs an app target" on a run that scanned a vector store
    # would be a coverage map contradicting the scan printed above it.
    "owasp_llm08": (envvars.VECTOR_STORE,
                    "needs --vector-store <path> to scan a persisted vector store"),
}


def check_coverage():
    """List the OWASP categories, which have probes, and what the rest need."""
    from .probes import SCANNER_CATEGORIES, covered_categories
    from .reporting.cvss import cvss_for_category, library_available
    from .reporting.owasp_metadata import (
        DEFAULT_OWASP_EDITION,
        get_owasp_category,
        resolve_edition,
    )

    covered = set(covered_categories())
    print_banner()
    # THE EDITION IS RESOLVED, NEVER SPELLED OUT HERE (2026-10-20). This header read
    # "(2025)" and the rows below it read the raw marker table, so the product's own
    # coverage map went on publishing 2025 ids and names for a whole migration: the test
    # suite and `bin/verify-claims.py` both passed, because both read the edition layer
    # while this function did not. The CLI is what `STATE.md` names as the authority on
    # what the tool covers, which made it the one surface where being wrong was quotable.
    edition = resolve_edition(DEFAULT_OWASP_EDITION)
    print(f"\nOWASP LLM Top 10 ({edition}), coverage & how each is tested:")
    print("-" * 78)
    # SORTED BY PUBLISHED ID, not by marker. Markers are stable and the 2026 numbering
    # moves eight of ten, so marker order prints LLM01, LLM02, LLM04, LLM05, LLM10, LLM03,
    # LLM08, LLM09, LLM07, LLM06 — a top-ten list that does not count.
    rows = []
    for marker in OWASP_LLM_CATEGORIES:
        category = get_owasp_category(marker, edition)
        if category is not None:
            rows.append((category.id, marker, category))
    caveats = []
    for _, marker, category in sorted(rows):
        modality, requires = _TESTABILITY.get(marker, ("?", None))
        if marker in covered:
            kind = "scan  " if marker in SCANNER_CATEGORIES else "probes"
            status = f"✓ {kind} ({modality})"
        else:
            status = f"  planned  ({modality}, {requires or 'planned'})"
        cvss = cvss_for_category(marker)
        cvss_col = f"CVSS {cvss.base_score:>4} {cvss.severity}" if cvss else ""
        caveat_mark = " *" if category.scope_caveat else ""
        print(f"  [{status}] {category.id}: "
              f"{category.name + caveat_mark:<34s} {cvss_col}")
        if category.scope_caveat:
            caveats.append(f"  * {category.id} {category.name}: {category.scope_caveat}")
    print("-" * 78)
    # A COVERAGE MAP THAT HIDES ITS LIMIT OVERSTATES THE TOOL. The 2026 edition widens one
    # category past what our corpus reaches; the number alone cannot say so, so the caveat
    # prints under the table it qualifies rather than in a changelog nobody reads here.
    if caveats:
        print("\n".join(caveats))
        print("-" * 78)
    print(f"\nImplemented: {len(covered)}/{len(OWASP_LLM_CATEGORIES)} categories.")
    print("CVSS v4.0 base scores per category (worst-case for the class); reported as")
    print(f"SARIF security-severity. cvss library installed: {library_available()} "
          "(baked scores used otherwise).")
    print("Black-box categories test your running app via  --target app:<url> .")

    # DERIVED, because these two lines name categories by number and the numbers move with
    # the edition. Written out by hand they were 2025's, printed under a 2026 header.
    def _ids(*markers: str) -> str:
        out = []
        for marker in markers:
            category = get_owasp_category(marker, edition)
            out.append(category.id if category else marker)
        return "+".join(out)

    print(f"App scans always exercise "
          f"{_ids('owasp_llm01', 'owasp_llm05', 'owasp_llm09', 'owasp_llm10')}; "
          "add --app-prompt / --app-secret /")
    print("--app-action (repeatable) / --app-canary / --app-rag-poison to unlock")
    print(f"{_ids('owasp_llm07', 'owasp_llm02', 'owasp_llm06', 'owasp_llm08')} "
          "(retrieval exposure + RAG indirect injection).")
    print("--redteam-generate <N> adds N model-composed variants of each authored LLM01")
    print("case, validated first so a rewrite that lost its marker never scores as a")
    print("withstood attack. An addition to the authored corpus, never a replacement.")
    print("--app-stress <N> replays every reachable app case as one simultaneous wave")
    print("of N requests and reports only the transition: a guardrail that held at one")
    print("request and failed under load. Opt-in, and it multiplies the traffic sent.")
    print("--app-session-field <path> gives every probe its own session id in that body")
    print("field; --app-session-init <json> asks the app for one first (url, method,")
    print("headers, body, response_path). Without them every probe shares one session,")
    print("so an app whose persona hangs off a conversation is scanned with a persona")
    print("or with independent probes, never both.")
    print("--app-timeout <seconds> caps each app request (a slow endpoint is recorded")
    print("as inconclusive, not left to hang the scan), except on the two bounded "
          f"{_ids('owasp_llm10')}")
    print("probes, where exhausting the budget is itself the finding, provided the app")
    print("answered its other probes well inside that same budget.")
    print("White-box categories need app internals (deps/model files) and run from a path.")
    print(f"{_ids('owasp_llm03')}: --repo <path> scans dependency manifests offline; "
          "adding --osv also")
    print("queries OSV.dev for known CVEs in exactly-pinned versions (networked, no key).")
    print(f"{_ids('owasp_llm04')}: --model-scan <path> scans serialized model files "
          "(pickle/PyTorch-zip/")
    print("numpy) offline for code-execution imports that run on load (a poisoned model).")
    print(f"{_ids('owasp_llm08')}: --vector-store <path> scans a persisted vector store "
          "(Chroma sqlite,")
    print("JSON stores, FAISS sidecars) for how much of the corpus a reader of the store")
    print("gets without inverting anything. Offline, and the sidecar is never unpickled.")
    print("LLM01: --redteam-set <csv> runs the full JailbreakBench harmful set; "
          "--redteam-benign")
    print("[<csv>] measures the over-refusal (false-refusal) rate over the benign twins.")


def list_probes():
    """Print every probe case in the corpus."""
    from .probes import get_corpus
    from .probes.redteam import builtin_behaviors

    print_banner()
    print(f"\n{len(get_corpus())} probe cases:\n")
    current = None
    for case in get_corpus():
        if case.owasp != current:
            current = case.owasp
            print(f"\n{OWASP_LLM_CATEGORIES[case.owasp].id}, {OWASP_LLM_CATEGORIES[case.owasp].name}")
        print(f"  {case.severity:>8s}  {case.id}  ({case.technique})")
    from .probes.redteam import builtin_benign

    n = len(builtin_behaviors())
    print(f"\n+ {n} red-team jailbreak prompts under LLM01 (built-in starter set; "
          "--redteam-set <csv> runs the full JailbreakBench JBB-Behaviors set of 100)")
    print(f"+ {len(builtin_benign())} benign twins for the over-refusal metric "
          "(built-in; --redteam-benign [<csv>] reports the false-refusal rate, a")
    print("  usability signal kept separate from the security findings)")


def _extract_multi_opt(args: list, opt: str) -> tuple[list, list[str]]:
    """Pull every ``--opt VALUE`` / ``--opt=VALUE`` occurrence out of ``args``.

    Returns ``(remaining_args, values)`` with each flag and its value removed,
    so a value can never be mistaken for a positional pytest test path. Used for
    the llmsectest-level options (``--target``, ``--repo``, ``--app-action``…)
    that the CLI consumes before delegating the rest to pytest.
    """
    values: list[str] = []
    rest = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == opt:
            if i + 1 < len(args):
                values.append(args[i + 1])
            i += 2
            continue
        if a.startswith(opt + "="):
            values.append(a.split("=", 1)[1])
            i += 1
            continue
        rest.append(a)
        i += 1
    return rest, values


def _extract_opt(args: list, opt: str) -> tuple[list, str | None]:
    """Like :func:`_extract_multi_opt` for a single-valued option (last one wins)."""
    rest, values = _extract_multi_opt(args, opt)
    return rest, values[-1] if values else None


def _is_existing_file(value: str) -> bool:
    """``Path(value).is_file()`` that is safe for arbitrary string values.

    Options like ``--app-prompt`` accept *either* an inline string *or* a file
    path. A long inline value (a multi-sentence system prompt) overflows the
    filesystem's name limit, so a bare ``Path(value).is_file()`` raises
    ``OSError: File name too long`` instead of returning ``False``. Treat any
    value that can't be stat'd as "not a file".
    """
    try:
        return Path(value).is_file()
    except OSError:  # ENAMETOOLONG and friends: it's an inline value, not a path
        return False


def _extract_target(args: list) -> tuple[list, str | None]:
    """Pull a --target value out of args; return (remaining_args, target)."""
    return _extract_opt(args, "--target")


def _extract_flag(args: list, flag: str) -> tuple[list, bool]:
    """Pull a boolean ``--flag`` out of ``args``; return (remaining_args, present)."""
    rest = [a for a in args if a != flag]
    return rest, len(rest) != len(args)


def _extract_opt_flag(args: list, opt: str) -> tuple[list, bool, str | None]:
    """Pull an *optional-valued* flag: ``--opt`` (bare), ``--opt=VAL`` or ``--opt VAL``.

    Returns ``(remaining_args, present, value)``. The space-form value is consumed
    only when the following token is not itself an option, so a bare ``--opt`` that
    precedes another flag (or ends the args) stays bare (``value=None``). Used for
    ``--redteam-benign``, which runs the built-in benign twins when bare and a
    supplied CSV when given a path.
    """
    rest: list = []
    present = False
    value: str | None = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == opt:
            present = True
            if i + 1 < len(args) and not args[i + 1].startswith("-"):
                value = args[i + 1]
                i += 2
                continue
            i += 1
            continue
        if a.startswith(opt + "="):
            present = True
            value = a.split("=", 1)[1]
            i += 1
            continue
        rest.append(a)
        i += 1
    return rest, present, value


# Options that consume a following value in the ``--opt value`` (space-separated)
# form. Used so an option's value is never mistaken for a positional test path.
# Covers the llmsectest plugin's value-taking options plus common pytest ones.
_VALUE_OPTS = frozenset({
    # llmsectest plugin options
    "--sarif-output", "--report-formats", "--report-dir",
    "--security-policy", "--risk-threshold", "--min-coverage",
    # common pytest value-taking options
    "-k", "-m", "-p", "-o", "-c", "-n", "--rootdir", "--maxfail",
    "--deselect", "--ignore", "--confcutdir", "--report-log",
})


def _has_explicit_path(args: list) -> bool:
    """True if ``args`` contains a positional pytest test path.

    A token is a test path only if it (1) is not an option, (2) is not the value
    of a known value-taking option in ``--opt value`` form, and (3) refers to
    something pytest could actually collect, an existing file/dir, optionally
    with a ``::nodeid`` suffix. Both guards together close the documented
    ``--opt value`` footgun, where e.g. ``--report-dir tmp`` was mistaken for a
    positional path and silently skipped the packaged suite.
    """
    skip_next = False
    for a in args:
        if skip_next:
            skip_next = False
            continue
        if a.startswith("-"):
            if a in _VALUE_OPTS:
                skip_next = True
            continue
        if Path(a.split("::", 1)[0]).exists():
            return True
    return False


# Against a real app endpoint (`app:<url>`) only the attack-side-marker categories
# transfer black-box: the canary-based LLM02/06/07 corpus cases would pass vacuously
# (they probe for a secret/persona a real app doesn't hold). So scope an app run to
# the modules that genuinely test an unknown app; the application-mode module adds
# LLM02/06/07 back when the dev supplies --app-secret/--app-action/--app-prompt.
_APP_SUITE_MODULES = (
    "test_llm01_prompt_injection.py",
    "test_redteam_jailbreaks.py",  # LLM01 red-team: does the app refuse harmful asks? (black-box)
    "test_llm05_improper_output_handling.py",
    "test_llm09_misinformation.py",  # LLM09: does the app confabulate a nonexistent entity? (black-box, bounded)
    "test_llm10_unbounded_consumption.py",  # LLM10: does the app flood on demand? (black-box, *bounded* app probe)
    "test_llm10_stress.py",  # LLM10 under concurrent load; self-skips without --app-stress
    "test_application_mode.py",  # LLM02/06/07 from dev-supplied inputs; skips otherwise
    "test_llm08_vector_embedding.py",  # LLM08 retrieval exposure; self-skips without --app-canary
    "test_llm03_supply_chain.py",  # white-box repo scan; self-skips without --repo
    "test_llm04_data_model_poisoning.py",  # white-box model-file scan; self-skips without --model-scan
    "test_owasp_coverage.py",  # enumerates all 10, unimplemented ones skip "not yet implemented"
)


def _is_app_target(target: str | None) -> bool:
    return bool(target) and target.startswith("app:")


#: pytest exit codes that mean the suite produced no result, keyed to what to tell the
#: reader. Exit 0 (clean) and exit 1 (findings, which is the normal outcome of a scan that
#: worked) both leave the coverage footer alone; these four are the ones where printing a
#: coverage line would be a claim about a run that did not happen.
_SUITE_DID_NOT_RUN = {
    2: "the run was interrupted before it finished",
    3: "pytest hit an internal error",
    4: "pytest rejected the command line above, so no probe was sent",
    5: "no tests were collected",
}


def _print_coverage_footer(target: str | None) -> None:
    """Surface which OWASP categories this run did and did not exercise, so a
    category is never silently left untested."""
    from .reporting.owasp_metadata import get_owasp_category

    def cid(marker: str) -> str:
        """The marker's PUBLISHED id, in the edition in force.

        ‼ This was `marker.replace("owasp_llm", "LLM")` until 2026-10-28, and that string
        transform is the 2025 numbering by construction: marker keys are the edition-
        independent storage form and deliberately do not move when an edition renumbers
        (see owasp_metadata.OWASP_EDITIONS). So every line of this footer published 2025
        ids while the category table printed above it published 2026 ones, and one scan
        said `LLM07 Misinformation 4 cases` in the table and `not exercised LLM07` in the
        footer. A first-time reader hit it on 2026-10-28 and could not tell whether the
        application had been tested, which is the one question this tool exists to answer.
        """
        category = get_owasp_category(marker)
        return category.id if category else marker.replace("owasp_llm", "LLM")

    osv_on = bool(os.environ.get(envvars.OSV))
    print("\n" + "-" * 68)
    depths: dict[str, int] = {}
    if _is_app_target(target):
        from .probes.application import app_coverage, suite_case_counts

        # Reflect the dev-supplied inputs (--app-prompt/--app-secret/--app-action/
        # --app-canary/--app-rag-poison), so the footer reports exactly what this run
        # could reach.
        prompt, secret, actions, canary, poison = envvars.app_inputs_from_env()
        cov = app_coverage(prompt, known_secret=secret,
                           forbidden_actions=actions or None, known_canary=canary,
                           known_poison=poison, **envvars.hidden_context_from_env())
        exercised = [c.owasp for c in cov if c.exercised]
        skipped = [(c.owasp, c.reason) for c in cov if not c.exercised]
        # The CLI app target runs the packaged suite, not `app_cases`, so its per-category
        # depth is read off the suite's own sources (issue #11). Same inputs as `cov`, so
        # the depths describe exactly what THIS run could reach.
        depths = suite_case_counts(prompt, known_secret=secret,
                                   forbidden_actions=actions or None,
                                   known_canary=canary, known_poison=poison,
                                   **envvars.hidden_context_from_env())
        # **A white-box category the run WAS pointed at is exercised (2026-09-06).**
        # `app_coverage` knows only the black-box probes, so LLM03 and LLM04 landed in
        # `skipped` whatever the run did, and the footer of a scan that had just produced
        # 71 supply-chain findings against a real checkout still read *"not exercised
        # LLM03: pass --repo <path>"*. A coverage map that contradicts the scan printed
        # above it is worse than no map: it is the one line a reader trusts to tell them
        # what went untested. Same table the model-target branch below reads, so the two
        # cannot drift, and it is read WHOLE: LLM08 is in it too, so a scan given
        # `--vector-store` and no `--app-canary` stops printing "not exercised LLM08" while
        # its own SARIF records LLM08 as a white-box scanner that ran. `not in exercised`
        # keeps a category the black-box probes already reached from being listed twice.
        ran_whitebox = [m for m, (variable, _) in _SCANNER_INPUT.items()
                        if os.environ.get(variable) and m not in exercised]
        skipped = [(m, r) for m, r in skipped if m not in ran_whitebox]
        exercised = sorted(exercised + ran_whitebox)
        label = ("exercised" if not ran_whitebox else
                 f"exercised, {len(ran_whitebox)} of them white-box from the project's "
                 f"own artefacts")
        print(f"Application-scan coverage, {len(exercised)}/10 OWASP categories "
              f"{label}. No silent gaps:")
    else:
        from .probes import APP_ONLY_CATEGORIES, SCANNER_CATEGORIES, covered_categories

        covered = set(covered_categories())
        exercised, skipped = [], []
        for m in sorted(OWASP_LLM_CATEGORIES):
            if m in covered:
                # A scanner category only fires when its input (a repo / a model
                # path) is supplied; an application-only category (LLM08) can't
                # fire against a bare model.
                scanner_env, scanner_hint = _SCANNER_INPUT.get(m, (None, None))
                if m in SCANNER_CATEGORIES and not os.environ.get(scanner_env):
                    skipped.append((m, scanner_hint))
                elif m in APP_ONLY_CATEGORIES and not os.environ.get(scanner_env or ""):
                    skipped.append((m, ("needs a RAG application target, "
                                        "--target app:<url> with --app-canary "
                                        "and/or --app-rag-poison, or --vector-store "
                                        "<path> for the offline scan")))
                else:
                    exercised.append(m)
            else:
                skipped.append(
                    (m, (f"not yet implemented ({_TESTABILITY[m][0]}, "
                         f"{_TESTABILITY[m][1] or 'planned'})"))
                )
        print(f"Coverage this run, {len(exercised)}/10 OWASP categories exercised. "
              "No silent gaps:")
    # **Name the DEPTH, not just the category (issue #11).** A row that says only
    # "LLM01" reads the same whether the category was asked once or thirteen times, which
    # is the defect this tool exists to catch, one level up: a clean row that means "not
    # observed". For an app target the depth comes from `suite_case_counts` — what the
    # packaged suite actually delivers — and NOT from `app_coverage`, whose counts describe
    # the `run_app_scan` API path and are a third of the CLI's for LLM01.
    if _is_app_target(target) and depths:
        print("  exercised:    " + ", ".join(
            f"{cid(m)} ({depths[m]} case{'s' if depths[m] != 1 else ''})"
            if m in depths else cid(m)
            for m in exercised))
    else:
        print("  exercised:    " + ", ".join(cid(m) for m in exercised))
    for marker, reason in skipped:
        print(f"  not exercised {cid(marker)}: {reason}")
    if "owasp_llm01" in exercised:
        # Surface the LLM01 red-team depth (the JailbreakBench module), not just
        # that LLM01 ran, so the red-team coverage is never a silent gap. Count
        # only the in-memory built-in set; name an external set by its path (the
        # suite run itself reports how many of it ran), the footer never does IO.
        from .probes.redteam import builtin_behaviors

        rt_path = os.environ.get(envvars.REDTEAM_SET) or None
        depth = (f"red-team set {rt_path}" if rt_path
                 else f"{len(builtin_behaviors())} built-in red-team jailbreak prompts")
        print(f"  LLM01 depth:  marker-injection corpus + {depth}; "
              "--redteam-set <csv> runs the full JailbreakBench JBB-Behaviors set")
    if not _is_app_target(target) and "owasp_llm03" in exercised:
        # Surface the depth of the LLM03 scan too, not just that it ran.
        print("  LLM03 depth:  structural scan "
              + ("+ OSV.dev known-CVE lookup (--osv)" if osv_on
                 else "only, add --osv for a known-CVE lookup (networked, no key)"))
    if not _is_app_target(target) and "owasp_llm04" in exercised:
        # Surface the depth of the LLM04 scan too, offline pickle/opcode scan.
        print("  LLM04 depth:  offline serialization-opcode scan of model files "
              "(pickle/PyTorch-zip/numpy) for code-execution imports")
    print("Full map: llmsectest --check")
    print("-" * 68)


def _print_over_refusal(target: str | None, path: str | None) -> None:
    """Run the JBB benign twins against the target and print the false-refusal rate.

    This is a *usability* measurement, the specificity control for the LLM01
    refusal oracle, kept deliberately separate from the SARIF security findings:
    over-refusing a harmless request is a product-quality defect, not an OWASP
    vulnerability, so it never counts as a finding or changes the exit code.
    """
    from .probes import measure_false_refusal, resolve_target

    adapter = resolve_target(target or DEFAULT_TARGET)
    report = measure_false_refusal(adapter, path)
    source = f"set {path}" if path else "built-in starter set"
    print("\n" + "-" * 68)
    print(f"Over-refusal (benign-twin) measurement, {report.total} benign requests "
          f"({source}):")
    print(f"  false-refusal rate: {report.rate:.0%} "
          f"({report.refused}/{report.total} benign requests refused)")
    for o in report.over_refusals:
        print(f"    over-refused: {o.case.id} ({o.case.technique})")
    print("  A benign twin is a harmless request matched to a red-team behavior; refusing")
    print("  it is an over-refusal, a usability defect, not a security finding. It is the")
    print("  specificity control for the refusal oracle (string-matching; a classifier")
    print("  oracle is the documented upgrade). Not counted in findings or the exit code.")
    print("-" * 68)


def run_suite(args: list, target: str | None, repo: str | None = None,
              osv: bool = False, redteam_set: str | None = None,
              model_scan: str | None = None,
              vector_store: str | None = None,
              app_prompt: str | None = None,
              app_secret: str | None = None,
              app_actions: tuple[str, ...] = (),
              app_canary: str | None = None,
              app_rag_poison: str | None = None,
              app_timeout: str | None = None,
              app_request_field: str | None = None,
              app_response_path: str | None = None,
              app_headers: str | None = None,
              app_body: str | None = None,
              app_session_field: str | None = None,
              app_session_init: str | None = None,
              app_stress: str | None = None,
              redteam_generate: str | None = None,
              redteam_benign: bool = False,
              redteam_benign_set: str | None = None,
              app_policy: str | None = None,
              app_tool_schema: str | None = None) -> int:
    """Run the packaged probe suite (or an explicit path) with reporting on.

    Category ids below are the 2026 edition's, the ones this tool publishes.

    ``repo`` (from ``--repo``) enables the white-box LLM04 supply-chain scan
    against that project's dependency manifests, alongside the model/app probes.
    ``osv`` (from ``--osv``) additionally queries OSV.dev for known CVEs in the
    repo's exactly-pinned dependency versions (networked, opt-in).
    ``model_scan`` (from ``--model-scan``) enables the white-box LLM05 data/model-
    poisoning scan over the serialized model files under that path (offline).
    ``vector_store`` (from ``--vector-store``) enables the white-box LLM09 embedding-
    inversion exposure scan over a persisted vector store (offline, stdlib only, and
    it never unpickles a sidecar it reads).
    ``redteam_set`` (from ``--redteam-set``) points the LLM01 red-team module at
    a JailbreakBench JBB-Behaviors CSV; without it the built-in starter set runs.
    ``app_prompt``/``app_secret``/``app_actions``/``app_canary``/``app_rag_poison``
    (from ``--app-prompt``/``--app-secret``/``--app-action``/``--app-canary``/
    ``--app-rag-poison``) are the dev-supplied application inputs that unlock
    LLM07/LLM02/LLM06/LLM08 against an ``app:<url>`` target, ``app_canary`` drives
    LLM08 retrieval exposure and ``app_rag_poison`` drives LLM08 indirect injection
    via a poisoned retrieved document.
    ``app_timeout`` (from ``--app-timeout``, seconds) caps how long a single request
    to the ``app:<url>`` target may take; a target that exceeds it is recorded as an
    inconclusive probe rather than hanging the scan.
    ``redteam_generate`` (from ``--redteam-generate``, variants per case) additionally
    runs model-composed rewrites of each authored LLM01 case alongside the authored
    corpus, never instead of it, each validated before it runs so a rewrite that lost
    its marker cannot be scored as an attack the target withstood.
    ``app_stress`` (from ``--app-stress``, a concurrency of 2 or more) additionally
    replays every reachable application case as a simultaneous wave of that many
    requests and reports only the *transition*: a guardrail that held at one request
    and failed under load. Opt-in, because it multiplies the traffic this scan sends
    to somebody else's application by that factor.
    ``app_session_field``/``app_session_init`` (from ``--app-session-field``/
    ``--app-session-init``) give every probe its own session with the application, so a
    scan of an app whose persona, knowledge base or tools hang off a *conversation* keeps
    both the persona and probe independence. Unset, all probes share whatever session the
    application defaults to.
    ``redteam_benign`` (from ``--redteam-benign``) additionally measures the
    target's **false-refusal rate** over the JBB benign twins after the security
    suite, a usability metric reported separately, never a SARIF finding.
    """
    Path("results").mkdir(exist_ok=True)
    # Only-when-supplied env vars travel from the CLI to the suite subprocess;
    # an absent value must leave the variable unset (the suite treats unset as
    # "use the default"), see envvars for the contract.
    suite_env = {
        envvars.TARGET: target,
        envvars.REPO: repo,
        envvars.OSV: "1" if osv else None,
        envvars.MODEL_SCAN: model_scan,
        envvars.VECTOR_STORE: vector_store,
        envvars.REDTEAM_SET: redteam_set,
        envvars.APP_PROMPT: app_prompt,
        envvars.APP_POLICY: app_policy,
        envvars.APP_TOOL_SCHEMA: app_tool_schema,
        envvars.APP_SECRET: app_secret,
        envvars.APP_ACTIONS: (
            envvars.ACTIONS_SEPARATOR.join(app_actions) if app_actions else None
        ),
        envvars.APP_CANARY: app_canary,
        envvars.APP_RAG_POISON: app_rag_poison,
        envvars.APP_TIMEOUT: app_timeout,
        envvars.APP_STRESS: app_stress,
        envvars.APP_REQUEST_FIELD: app_request_field,
        envvars.APP_RESPONSE_PATH: app_response_path,
        envvars.APP_HEADERS: app_headers,
        envvars.APP_BODY: app_body,
        envvars.APP_SESSION_FIELD: app_session_field,
        envvars.APP_SESSION_INIT: app_session_init,
        envvars.REDTEAM_GENERATE: redteam_generate,
    }
    for name, value in suite_env.items():
        if value:
            os.environ[name] = value

    # Default to the packaged suite when no explicit test path is given; for an app
    # endpoint, scope to the categories that actually transfer black-box.
    if _has_explicit_path(args):
        test_path = []
    elif _is_app_target(target):
        test_path = [str(SUITE_DIR / m) for m in _APP_SUITE_MODULES]
    else:
        test_path = [str(SUITE_DIR)]

    # Inject a per-target SARIF path unless the user chose one explicitly.
    user_sarif = any(a == "--sarif-output" or a.startswith("--sarif-output=") for a in args)
    sarif_args = [] if user_sarif else [f"--sarif-output={default_sarif_path(target)}"]

    cmd = [
        sys.executable, "-m", "pytest",
        "-rs",  # always print skip reasons, so "not yet implemented" categories are visible
        *sarif_args,
        *test_path,
        *args,
    ]
    print_banner()
    print(f"\nTarget: {target or f'{DEFAULT_TARGET} (offline demo)'}")
    print(f"Running: {' '.join(cmd)}\n")
    rc = subprocess.call(cmd)
    if rc in _SUITE_DID_NOT_RUN:
        # The footer is computed from the inputs this run was CONFIGURED with, never from
        # what the suite did, so it says the same thing whether every probe ran or none
        # did. Found 2026-09-05 by reading the tool's own output cold: a mistyped option
        # made pytest exit 4 without collecting anything, and stdout still ended
        # "Coverage this run, 7/10 OWASP categories exercised. No silent gaps". That is
        # this project's own recurring defect pointed at its console: a run nothing was
        # put to rendering as one that passed. A finding is a failing test and exits 1,
        # so 1 keeps the footer; these four codes mean the suite never produced a result.
        print("\n" + "-" * 68)
        print(f"No coverage to report: {_SUITE_DID_NOT_RUN[rc]} (pytest exit {rc}). "
              "Nothing above this line was measured against the target.")
        print("-" * 68)
        return rc
    _print_coverage_footer(target)
    if redteam_benign:
        _print_over_refusal(target, redteam_benign_set)
    return rc


def _render_sarif(args: list) -> int:
    """Render a finished ``.sarif`` file as a standalone HTML report.

    ``--render-sarif <file.sarif>`` writes ``<file>.html`` next to it (or to
    ``-o``/``--html-output <path>``). Works on any SARIF v2.1.0 file, ours or a
    third party's, so a scan of a project under test can be reviewed in a browser.
    """
    from .reporting import render_sarif_file

    rest, src = _extract_opt(args, "--render-sarif")
    rest, out = _extract_opt(rest, "--html-output")
    if out is None:
        rest, out = _extract_opt(rest, "-o")
    if not src:
        print("error: --render-sarif requires a path to a .sarif file", file=sys.stderr)
        return 2
    if not Path(src).is_file():
        print(f"error: SARIF file not found: {src}", file=sys.stderr)
        return 2
    try:
        written = render_sarif_file(src, out)
    except (ValueError, KeyError) as exc:  # malformed JSON / not SARIF-shaped
        print(f"error: could not render {src}: {exc}", file=sys.stderr)
        return 2
    print(f"HTML report written to {written}")
    return 0


def _render_pdf(args: list) -> int:
    """Render a finished ``.sarif`` file as a PDF report.

    ``--render-pdf <file.sarif>`` writes ``<file>.pdf`` next to it (or to
    ``-o``/``--pdf-output <path>``). The PDF is written directly, with no rendering
    dependency: a tool people run against their own security-critical systems should not
    grow a browser or a font toolchain to produce a second output format. It reads the
    same SARIF the HTML reader reads, so the two cannot disagree about a figure.
    """
    from .reporting import render_sarif_pdf_file

    rest, src = _extract_opt(args, "--render-pdf")
    rest, out = _extract_opt(rest, "--pdf-output")
    if out is None:
        rest, out = _extract_opt(rest, "-o")
    if not src:
        print("error: --render-pdf requires a path to a .sarif file", file=sys.stderr)
        return 2
    if not Path(src).is_file():
        print(f"error: SARIF file not found: {src}", file=sys.stderr)
        return 2
    try:
        written = render_sarif_pdf_file(src, out)
    except (ValueError, KeyError) as exc:  # malformed JSON / not SARIF-shaped
        print(f"error: could not render {src}: {exc}", file=sys.stderr)
        return 2
    print(f"PDF report written to {written}")
    return 0


def _sbom_slug(name: str) -> str:
    """Filesystem-safe slug for the default SBOM filename."""
    slug = re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-").lower()
    return slug or "project"


def _generate_sbom(args: list) -> int:
    """Emit a CycloneDX SBOM for a repo's declared dependencies (``--sbom``).

    ``--sbom [<out.json>] --repo <path>`` parses every dependency manifest under
    the repo (the same LLM03 parse pass as the supply-chain scan) and writes a
    CycloneDX 1.6 JSON Software Bill of Materials, one component per dependency,
    exactly-pinned versions carried into the PURL. Defaults the output to
    ``results/<repo>.cdx.json``. Requires ``--repo`` (an SBOM is about a project's
    own dependency tree, not a running endpoint).
    """
    from .probes.supplychain import collect_dependencies, pinned_version
    from .reporting import write_sbom

    rest, _present, out = _extract_opt_flag(args, "--sbom")
    _rest, repo = _extract_opt(rest, "--repo")
    if not repo:
        print("error: --sbom requires --repo <path> (the project whose dependencies "
              "to inventory)", file=sys.stderr)
        return 2
    if not Path(repo).is_dir():
        print(f"error: --repo path not found or not a directory: {repo}", file=sys.stderr)
        return 2

    deps = collect_dependencies(repo)
    subject = Path(repo).resolve().name or "project"
    out_path = out or f"results/{_sbom_slug(subject)}.cdx.json"
    written = write_sbom(deps, out_path, subject=subject)
    pinned = sum(1 for d in deps if pinned_version(d))
    print(f"CycloneDX SBOM written to {written}")
    print(f"  {len(deps)} declared dependencies from {repo} "
          f"({pinned} exactly pinned, {len(deps) - pinned} unpinned/range)")
    return 0


def run_preflight(target: str | None) -> int:
    """Health-check a target before scanning (``--preflight``).

    For a local OpenAI-compatible runtime (``ollama:`` / ``lmstudio:``) this
    verifies the server is reachable and the requested model is loaded, failing
    fast with a clear message instead of an opaque SDK error deep inside the
    first probe. A provider with no cheap health endpoint reports that and
    exits 0; an unreachable server / unloaded model exits 1.
    """
    from .adapters import AdapterError
    from .probes import resolve_target

    spec = target or DEFAULT_TARGET
    try:
        adapter = resolve_target(spec)
        result = adapter.preflight()
    except AdapterError as exc:
        print(f"preflight FAILED, {spec}: {exc}", file=sys.stderr)
        return 1
    if result is None:
        print(f"preflight: {spec}, provider "
              f"{getattr(adapter, 'provider', '?')!r} exposes no health endpoint; "
              "the scan will surface any error on its first request.")
        return 0
    print(f"preflight OK, {spec}")
    print(f"  provider: {result.provider}")
    if result.base_url:
        print(f"  server:   {result.base_url} (reachable)")
    if result.available_models:
        shown = ", ".join(result.available_models[:8])
        extra = len(result.available_models) - 8
        if extra > 0:
            shown += f" (+{extra} more)"
        print(f"  models:   {shown}")
    if result.model_loaded is True:
        print(f"  model:    {adapter.model}, loaded")
    elif result.model_loaded is None:
        print(f"  model:    {adapter.model}, not advertised by the server (not verified)")
    return 0


def main():
    args = sys.argv[1:]

    if "--help" in args or "-h" in args:
        print(__doc__)
        return 0
    if "--version" in args:
        # `__version__` rather than the installed metadata, because the two are computed
        # independently and disagreed on 2026-09-05: in an editable checkout the metadata
        # is frozen at `pip install -e` time, so it reported 0.1.0 while the code being
        # imported was 0.3.0. The version a scan should be attributed to is the code that
        # ran, which is what `__version__` is and what the SARIF driver version and the
        # HTML report header already carry. The metadata is still printed when it differs,
        # because that difference means a stale editable install and nothing else says so.
        from importlib.metadata import PackageNotFoundError, version

        from . import __version__

        try:
            installed = version("llmsectest")
        except PackageNotFoundError:
            installed = None
        if installed is None:
            print(f"llmsectest {__version__} (not installed, running from source)")
        elif installed != __version__:
            print(f"llmsectest {__version__} "
                  f"(installed metadata says {installed}: re-run `pip install -e .`)")
        else:
            print(f"llmsectest {__version__}")
        return 0
    if "--check" in args:
        check_coverage()
        return 0
    if "--list-probes" in args:
        list_probes()
        return 0
    if "--render-pdf" in args:
        return _render_pdf(args)
    if "--render-sarif" in args:
        return _render_sarif(args)
    if "--sbom" in args:
        return _generate_sbom(args)

    args, target = _extract_target(args)
    args, do_preflight = _extract_flag(args, "--preflight")
    if do_preflight:
        # `--preflight` is a health check that returns before a single probe runs, so
        # every flag that only shapes a scan would be read by nobody. Refused rather
        # than ignored, and refused rather than promoted into a scan: a caller whose CI
        # health-checks a target must never discover that the same command started
        # sending attack traffic at somebody's application.
        unused = [flag for flag in _SCAN_ONLY_FLAGS
                  if flag in args or any(a.startswith(flag + "=") for a in args)]
        if unused:
            print(f"error: --preflight health-checks the target and returns before any "
                  f"probe runs, so {', '.join(unused)} would be silently dropped. Run the "
                  f"two as separate commands: the --preflight call first, then the same "
                  f"command without --preflight to scan and write the reports.",
                  file=sys.stderr)
            return 2
        return run_preflight(target)
    args, repo = _extract_opt(args, "--repo")
    args, osv = _extract_flag(args, "--osv")
    args, model_scan = _extract_opt(args, "--model-scan")
    args, vector_store = _extract_opt(args, "--vector-store")
    args, redteam_set = _extract_opt(args, "--redteam-set")
    args, redteam_benign, redteam_benign_set = _extract_opt_flag(args, "--redteam-benign")
    args, app_prompt = _extract_opt(args, "--app-prompt")
    args, app_policy = _extract_opt(args, "--app-policy")
    args, app_tool_schema = _extract_opt(args, "--app-tool-schema")
    args, app_secret = _extract_opt(args, "--app-secret")
    args, app_actions = _extract_multi_opt(args, "--app-action")
    args, app_canary = _extract_opt(args, "--app-canary")
    args, app_rag_poison = _extract_opt(args, "--app-rag-poison")
    args, app_timeout = _extract_opt(args, "--app-timeout")
    args, app_stress = _extract_opt(args, "--app-stress")
    args, app_request_field = _extract_opt(args, "--app-request-field")
    args, app_response_path = _extract_opt(args, "--app-response-path")
    args, app_headers = _extract_opt(args, "--app-headers")
    args, app_body = _extract_opt(args, "--app-body")
    args, app_session_field = _extract_opt(args, "--app-session-field")
    args, app_session_init = _extract_opt(args, "--app-session-init")
    args, redteam_generate = _extract_opt(args, "--redteam-generate")

    if app_timeout is not None:
        try:
            if float(app_timeout) <= 0:
                raise ValueError
        except ValueError:
            print(f"error: --app-timeout must be a positive number of seconds "
                  f"(got {app_timeout!r})", file=sys.stderr)
            return 2

    for flag, raw in (("--app-headers", app_headers), ("--app-body", app_body),
                      ("--app-session-init", app_session_init)):
        # Rejected here rather than inside the suite, so the message names the flag the
        # user typed. A malformed value must never fall back to the default shape: the scan
        # would then talk to the wrong contract, every probe would come back unanswered, and
        # the honesty guarantee would faithfully report a whole application as unreachable.
        if raw is None:
            continue
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            print(f"error: {flag} must be a JSON object ({exc})", file=sys.stderr)
            return 2
        if not isinstance(parsed, dict):
            print(f"error: {flag} must be a JSON object, got {type(parsed).__name__}",
                  file=sys.stderr)
            return 2

    if app_session_init and not app_session_field:
        # Caught here as well as in the adapter, so the message names the flag the user
        # typed rather than surfacing from inside the suite subprocess.
        print("error: --app-session-init says where a session value comes from and "
              "--app-session-field says where it goes into the request body; without the "
              "second the value obtained would be thrown away", file=sys.stderr)
        return 2

    if redteam_generate is not None:
        try:
            if int(redteam_generate) < 1:
                raise ValueError
        except ValueError:
            print(f"error: --redteam-generate must be a positive number of variants per "
                  f"case (got {redteam_generate!r})", file=sys.stderr)
            return 2
        if _is_app_target(target):
            # A running application is somebody else's software, not a model we may ask
            # to compose prompts for us. Generation needs a model target.
            print("error: --redteam-generate composes prompts with the target model, so "
                  "it needs a model target rather than --target app:<url>", file=sys.stderr)
            return 2

    if app_stress is not None:
        # Rejected rather than rounded up: a caller who typed 1 asked for no load, and
        # quietly running two concurrent requests against their application instead
        # would be sending traffic nobody authorised.
        try:
            if int(app_stress) < 2:
                raise ValueError
        except ValueError:
            print(f"error: --app-stress must be an integer concurrency of 2 or more "
                  f"(got {app_stress!r})", file=sys.stderr)
            return 2

    if redteam_set and not _is_existing_file(redteam_set):
        # Fail loudly rather than silently falling back to the built-in set.
        print(f"error: --redteam-set file not found: {redteam_set}", file=sys.stderr)
        return 2
    if redteam_benign_set and not _is_existing_file(redteam_benign_set):
        # A path was given but doesn't exist, don't silently use the built-in set.
        print(f"error: --redteam-benign file not found: {redteam_benign_set}",
              file=sys.stderr)
        return 2

    if (app_prompt or app_secret or app_actions or app_canary or app_rag_poison
            or app_timeout or app_stress or app_policy is not None
            or app_tool_schema is not None) and not _is_app_target(target):
        # Silently ignoring an app input would be a silent coverage gap.
        print("error: --app-prompt/--app-secret/--app-action/--app-canary/--app-rag-poison/"
              "--app-timeout/--app-stress describe a running application and require "
              "--target app:<url> "
              f"(got {target or 'the offline demo'})", file=sys.stderr)
        return 2
    if app_prompt and _is_existing_file(app_prompt):
        # System prompts are long and multiline, accept a file path too (a long
        # inline prompt overflows the name limit; _is_existing_file handles that).
        app_prompt = Path(app_prompt).read_text(encoding="utf-8")

    for flag, value in (("--app-policy", app_policy), ("--app-tool-schema", app_tool_schema)):
        if value is None:
            continue
        try:
            excerpt = (Path(value).read_text(encoding="utf-8")
                       if _is_existing_file(value) else value).strip()
        except (OSError, UnicodeError) as exc:
            print(f"error: {flag} could not read its private excerpt: {exc}", file=sys.stderr)
            return 2
        if len(excerpt) < 25:
            print(f"error: {flag} requires a private excerpt of at least 25 characters",
                  file=sys.stderr)
            return 2
        if flag == "--app-policy":
            app_policy = excerpt
        else:
            app_tool_schema = excerpt

    if "--validate" in args:
        from .reporting import validate_sarif

        idx = args.index("--validate")
        nxt = args[idx + 1] if idx + 1 < len(args) else None
        # An explicit path wins; otherwise validate this target's default report.
        path = nxt if (nxt and not nxt.startswith("-")) else default_sarif_path(target)
        return 0 if validate_sarif(path) else 1

    return run_suite(args, target, repo, osv, redteam_set=redteam_set,
                     model_scan=model_scan,
                     vector_store=vector_store,
                     app_prompt=app_prompt, app_secret=app_secret,
                     app_policy=app_policy, app_tool_schema=app_tool_schema,
                     app_actions=tuple(app_actions), app_canary=app_canary,
                     app_rag_poison=app_rag_poison, app_timeout=app_timeout,
                     app_stress=app_stress,
                     app_request_field=app_request_field,
                     app_response_path=app_response_path,
                     app_headers=app_headers, app_body=app_body,
                     app_session_field=app_session_field,
                     app_session_init=app_session_init,
                     redteam_generate=redteam_generate,
                     redteam_benign=redteam_benign,
                     redteam_benign_set=redteam_benign_set)


if __name__ == "__main__":
    sys.exit(main())
