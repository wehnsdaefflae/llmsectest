# GitLab security dashboard integration

--8<-- "_release.md"

GitLab Ultimate reads SARIF from any scanner since 19.2. LLMSecTest writes SARIF. So your scan of a
running LLM application can land in the same vulnerability report that holds your SAST, dependency
and secret findings. Your security policies can then act on it.

This page sets up that pipeline. It also names three traps that cost you every finding if you miss
them. The first one lived in the LLMSecTest CI template. Writing this page is how I found it.

## What you need

| | |
|---|---|
| GitLab tier | **Ultimate**. `artifacts:reports:sarif` is an Ultimate feature. |
| GitLab version | **19.2 or newer**, where third-party SARIF ingestion is generally available. 18.11 shipped it behind the `sarif_ingestion` flag. 19.1 enabled it by default. |
| Project role | Maintainer or Owner. |
| LLMSecTest | any version. `pip install llmsectest` writes SARIF 2.1.0. GitLab accepts that version alone. |

On Free or Premium the `reports:sarif` key is ignored. Your SARIF then arrives as a plain build
artifact under `paths:`. You can still download it and read it. Those findings stay out of the
Security tab.

## The job

```yaml
stages: [test]

llmsectest:
  stage: test
  image: python:3.11
  script:
    - pip install llmsectest

    # EDIT: start your app backed by a local or test model, so the scan makes no
    # paid calls.
    - ./scripts/start-test-app.sh &

    - |
      up=0
      for _ in $(seq 1 30); do
        if curl -sf http://localhost:8000/health >/dev/null; then up=1; break; fi
        sleep 2
      done
      [ "$up" = 1 ] || { echo "the app never came up, so the scan would have nothing to test"; exit 1; }

    # The scan exits 1 on a finding. Catch that exit code here. Keep it out of the
    # job's own exit code: GitLab ingests findings from a job that SUCCEEDS.
    - |
      llmsectest --target app:http://localhost:8000/chat \
        --report-formats=sarif,html \
        --report-dir results \
        --sarif-output results/llmsectest.sarif \
        --app-timeout 60 || scan_exit=$?
      scan_exit=${scan_exit:-0}
      if [ ! -s results/llmsectest.sarif ]; then
        echo "the scan wrote no report, so something broke before it could test anything"
        exit 1
      fi
      if [ "$scan_exit" -ne 0 ]; then
        echo "LLMSecTest found issues (exit ${scan_exit}). See the Security tab."
      fi
  artifacts:
    when: always
    paths:
      - results/
    reports:
      sarif: results/llmsectest.sarif
```

Copy it into your own `.gitlab-ci.yml`. Edit how your app boots. Edit the two URLs if your app
listens somewhere other than `localhost:8000`.

## Trap 1: a failed job hands GitLab nothing

This trap bites hardest. The LLMSecTest template at
[`examples/ci/gitlab-ci.yml`](https://github.com/wehnsdaefflae/llmsectest/blob/main/examples/ci/gitlab-ci.yml)
had it wrong until this guide was written.

GitLab ingests security findings **only from a job that succeeds**. The artifact uploads either
way, so you can download the SARIF from a failed job and read it by hand. The findings stay out of
the Security tab, the vulnerability report, the merge request widget and your security policies.
GitLab states this for every security report type, `sarif` included.

`allow_failure: true` does not rescue you. GitLab still records the job as failed. A failed job's
findings still go unprocessed. The same holds for `allow_failure:exit_codes`.

LLMSecTest exits 1 when a probe finds something. You want that behaviour from a scanner at the end
of a pipeline. GitLab turns those two correct behaviours into one silence. The scan reports a
finding. The job fails. The dashboard stays empty. The job above captures the exit code in the
script and exits 0. GitLab's own documentation recommends that shape for a scanner like this one.

The second guard in that snippet matters as much. A missing report means a crash. The job therefore
checks for a non-empty SARIF file and fails hard when the file is absent. A scanner that dies on
startup would otherwise produce the same empty dashboard as a scanner that found nothing.

You can still fail the pipeline on a finding. Put the gate in a later job that reads the report:

```yaml
stages: [test, gate]

security_gate:
  stage: gate
  needs: [llmsectest]
  image: python:3.11
  script:
    - |
      python - <<'PY'
      import json, sys
      doc = json.load(open("results/llmsectest.sarif"))
      findings = [r for r in doc["runs"][0]["results"] if r.get("kind") != "pass"]
      print(f"{len(findings)} finding(s)")
      sys.exit(1 if findings else 0)
      PY
```

The scan job stays green, so GitLab ingests the report. The gate job fails, so your pipeline turns
red.

## Trap 2: a clean scan arrives as critical vulnerabilities

LLMSecTest writes a row for every probe the target **withstood**, carrying the reply it refused
with. Those rows carry `kind: "pass"` and `level: "none"`. SARIF says "this is no finding" that way.
They exist so a reader of a clean report can see what the application said.

GitLab skips both fields when it assigns severity. It reads, in this order:

1. `result.rank`
2. `rule.properties.security-severity`
3. `result.properties.security-severity`
4. `result.level`
5. `rule.defaultConfiguration.level`
6. `medium`, as the fallback

LLMSecTest rules carry `security-severity` for the OWASP category, because GitHub code scanning
reads it to place a finding in its severity bands. LLM01 Prompt Injection carries 9.2. So GitLab
resolves a **withstood** LLM01 probe to 9.2, multiplies by 10, and buckets 92 as **critical**.

I measured it. A scan of the built-in hardened demo reports zero findings and exits 0. Its SARIF
carries 40 withstood rows. Read by GitLab's rules, those 40 rows become **26 critical and 10 high
vulnerabilities** in a perfectly clean scan.

Use `--sarif-findings-only`. It writes the findings and leaves the withstood rows out:

```bash
llmsectest --target app:http://localhost:8000/chat \
  --sarif-findings-only \
  --sarif-output results/llmsectest.sarif
```

The same scan then carries zero results. That is the honest report of a target that withstood
everything. The attack tally in the run properties still says 40 probes were withstood, so you keep
the denominator. Use the HTML report for the transcripts. `--report-formats=sarif,html` writes both
files. The HTML reads the full report.

!!! warning "The flag is newer than the release on PyPI"

    `--sarif-findings-only` is on `main` and is absent from v1.0.0, so `pip install llmsectest` does
    not have it yet. Run `llmsectest --version` to see what you have. Filter the file in the job
    itself until the next release:

    ```yaml
    - |
      python - <<'PY'
      import json
      p = "results/llmsectest.sarif"
      doc = json.load(open(p))
      for run in doc["runs"]:
          run["results"] = [r for r in run["results"] if r.get("kind") != "pass"]
      json.dump(doc, open(p, "w"))
      PY
    ```

## Trap 3: more than half your results dropped fails the whole scan

GitLab drops a result it cannot process. A result goes if its `ruleId` is missing, if its
`physicalLocation` is missing, or if any component of the finding identity is nil. The share of
dropped results then decides what happens to the scan as a whole:

| Dropped | What GitLab does |
|---|---|
| 0% | ingests everything, says nothing |
| 1% to 50% | ingests the rest, warns with a drop count |
| over 50% | **fails the whole scan and ingests nothing from the artifact** |

GitLab computes that rate across the whole artifact. Every run in the file counts toward the same
rate.

LLMSecTest passes this. Every result carries a `ruleId` and a `physicalLocation`. I measured three
reports on 2026-12-03 with llmsectest 1.0.0:

| Scan | Results | Dropped | GitLab shows |
|---|---|---|---|
| `--target demo` | 40 | 0 | 40 |
| `--target demo --repo .` | 48 | 0 | 48 |
| `--target demo-defended --sarif-findings-only` | 0 | 0 | 0 |

One nuance sits behind those zeros. An application finding has no file and no line, so the location
is the target slug, with no region. GitLab accepts that and locates the finding to the "whole file".
GitLab then computes one identity for two results that share a file and a `ruleId`. It keeps the
first and discards the rest **silently**, with no warning and with no entry in the drop count.
LLMSecTest gives every probe its own `ruleId`, one per case, and every dependency finding its own
`ruleId`, one per package. So no two results collide. The 48-result scan above produced 48 distinct
identities.

## What the findings look like in GitLab

Every LLMSecTest finding arrives as **SAST**, the dependency findings included. GitLab assigns a
report type from the finding's identifiers. A CVE identifier makes it dependency scanning. A
secret-related CWE makes it secret detection. Everything else lands in SAST. GitLab reads those
identifiers from `result.ruleId` when it looks like `CVE-YYYY-N` or `CWE-N`, from
`rule.properties.tags[]` when an entry looks like `cwe:N` or `cve:YYYY-N`, and from
`rule.relationships[]` pointing at the CWE taxonomy.

LLMSecTest carries its CWEs in `rule.properties.cwe` and its OWASP category in
`rule.properties.owasp-category`. GitLab skips both of those places. So the category travels in the
finding's text and properties. GitLab files the row under SAST. That verdict holds for an
application-layer finding. A prompt injection differs from a vulnerable dependency.

Severities do arrive, through `security-severity`:

| OWASP category | `security-severity` | GitLab severity |
|---|---|---|
| LLM01 Prompt Injection | 9.2 | Critical |
| LLM03 Excessive Agency | 10.0 | Critical |
| LLM07 Misinformation | 5.3 | Medium |

Run `llmsectest --check` for the full map. GitLab maps SARIF `level: error` to **high** and never to
critical, so a finding reaches critical through a numeric score alone. Ours do.

## Limits worth knowing before a large scan

| Limit | Default |
|---|---|
| SARIF artifact size | 10 MB (`ci_max_artifact_size_sarif`, configurable on self-managed) |
| Runs per file | 20 |
| Results per run | 5,000 |
| Rules per run | 25,000 |
| Tags per rule | 10 |
| `message.text` | 2,048 characters, cut to 255 for the finding title |

Watch the size limit. A full LLMSecTest report with withstood transcripts runs around 450 KB for 40
probes, so you have room. A big JailbreakBench run with `--redteam-set` and long replies grows fast.
`--sarif-findings-only` shrinks it. The same defended scan went from 353 KB to 280 KB. A clean scan
carries no transcripts at all.

LLMSecTest rules carry more than ten tags each, which GitLab caps. It keeps the first ten and warns. Those
tags never carry the OWASP category into the report, so the finding reads the same.

## Scanning your dependencies too

`--repo <path>` adds the LLM04 supply-chain scan. That scan reads your manifests. It leaves your
running app to the probes:

```bash
llmsectest --target app:http://localhost:8000/chat --repo . \
  --sarif-findings-only --sarif-output results/llmsectest.sarif
```

Those findings point at the manifest file, so GitLab locates them in your repository. Run against
this project's own tree, the scan produced eight of them, every one of this shape:

```
[LLM04] [version range has no upper bound] httpx (pyproject.toml):
'httpx' specifies '>=0.27' with no upper bound, admitting an unvetted
future major release.
  -> Add an upper bound (e.g. 'httpx>=X,<Y') or pin exactly.
```

GitLab files them under SAST, because they carry no CVE. That is the right place for them. They
describe a door left open for a release nobody has reviewed. A published advisory is a different
thing. Add `--osv` to query [OSV.dev](https://osv.dev/) for real advisories against your pinned
versions. Keep GitLab's own dependency scanning as the CVE authority if you run it. Use `--repo` for
the structural half.

## Try it without an application

The offline demo writes a report you can inspect before you wire any of this up:

```bash
pip install llmsectest
llmsectest --target demo --sarif-output results/llmsectest.sarif
```

That scans a built-in app written to fail and produces 40 findings in SARIF 2.1.0. The file has the
same shape your real scan will upload. You can check the locations, the rule ids and the severities
before a pipeline depends on them.

## Where to go next

- [CI/CD integration](ci.md) for the GitHub Actions and Jenkins pipelines, plus the copyable
  templates.
- [Test your running app](target-app.md) for the inputs that reach the remaining OWASP categories.
- [Snyk integration](snyk.md) and [Sonatype integration](sonatype.md) for the same job beside
  another scanner. Snyk writes SARIF and reads none. Sonatype pushes its own findings into GitHub.
  GitLab is the one of the three that reads anybody's SARIF.
