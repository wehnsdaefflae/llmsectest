# Sonatype integration

--8<-- "_release.md"

Sonatype Lifecycle reads the components you depend on. It matches your dependency tree against
Sonatype's own data and enforces policy on what it finds. LLMSecTest sends attacks to your running
application and reads what comes back.

A team that runs Lifecycle knows its supply chain. It knows nothing about what its LLM answers
users. A team that runs only LLMSecTest learns nothing about the vulnerable transitive dependency
three levels down. This page runs both in one pipeline and puts both sets of findings in one place.

## What each tool can see

| Question | Sonatype Lifecycle | LLMSecTest |
|---|---|---|
| Does this component carry a known vulnerability? | yes, against Sonatype's own data | `--repo <path> --osv`, against OSV.dev |
| Does this component break our licence policy? | yes | no |
| Is this component old, abandoned or badly maintained? | yes | no |
| Does this version range admit an unvetted future major release? | no | `--repo <path>`, offline |
| Which call path reaches the vulnerable method? | yes, `enable-reachability` for JVM binaries | no |
| Does the deployed app obey an injected instruction? | no | LLM01 probes |
| Does it leak its system prompt or a held secret? | no | LLM08, LLM02 probes |
| Does it call a privileged action without authorisation? | no | LLM03 probes |
| Does a poisoned retrieved document steer it? | no | LLM09 probes |
| Does it emit active HTML, SQL or shell content? | no | LLM10 probes |

The right-hand column needs a running endpoint. Point `--target app:<url>` at the deployment you
want tested, in staging or behind a flag in production.

## Both tools write SARIF. That is where they meet.

Sonatype's GitHub Actions emit SARIF and push it to GitHub code scanning themselves. The
`evaluate` and `run-iq-cli` actions take two parameters for this, documented by Sonatype:

- **`sarif-file`**: "Generates a SARIF file with a specified name containing all identified
  vulnerabilities. The SARIF file extension must be .sarif or .json."
- **`upload-sarif-file`**: "Enable this parameter to generate or use the generated sarif-file to
  update the 'Code scanning' section under the GitHub repository's Security tab." Default `false`.
  Without `sarif-file`, the generated file is named `result.sarif`.

Sonatype states the licence condition on the same page: **GitHub Advanced Security is available for
GitHub Enterprise customers and public repositories.** A private repository on a plan without GHAS
has no Security tab to upload to. The pipeline below then keeps both SARIF files as build artifacts
instead.

This runs the other way from Snyk, which writes SARIF but offers no route for loading another
scanner's results. Sonatype hands its findings to GitHub, so GitHub code scanning is the dashboard
that holds both tools. Read in Sonatype's documentation on 2026-12-02. Loading foreign SARIF *into*
IQ Server is a different question. Sonatype's action documentation describes no route for it.

## One GitHub Actions workflow with both

```yaml
name: security
on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    permissions:
      security-events: write      # both SARIF uploads need this
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.11" }

      # ---- Sonatype Lifecycle: the components ----------------------------
      - name: Sonatype evaluate
        id: sonatype
        continue-on-error: true
        uses: sonatype/actions/evaluate@v1
        with:
          iq-server-url: https://your.lifecycle.server
          username: ${{ secrets.LIFECYCLE_USERNAME }}
          password: ${{ secrets.LIFECYCLE_PASSWORD }}
          application-id: your-app
          scan-targets: pyproject.toml requirements.txt
          sarif-file: results/sonatype.sarif
          upload-sarif-file: true          # Sonatype uploads its own results

      # ---- LLMSecTest: the running application ----------------------------
      - run: pip install llmsectest

      - run: ./scripts/start-test-app.sh &

      - name: Wait for the app to answer
        run: |
          for _ in $(seq 1 30); do
            curl -sf http://localhost:8000/health >/dev/null && exit 0
            sleep 2
          done
          echo "the app never came up, so the scan would have nothing to test"
          exit 1

      - name: LLMSecTest
        id: llmsec
        continue-on-error: true
        run: |
          llmsectest --target app:http://localhost:8000/chat \
            --app-prompt prompt.txt \
            --app-secret "${{ secrets.CANARY_SECRET }}" \
            --sarif-output results/llmsectest.sarif \
            --app-timeout 60

      - name: Upload LLMSecTest SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results/llmsectest.sarif
          category: llmsectest         # a separate category, so neither upload clears the other

      - name: Fail the build on findings
        if: steps.llmsec.outcome == 'failure' || steps.sonatype.outcome == 'failure'
        run: exit 1
```

**Give each upload its own `category`.** GitHub treats a category as one tool's view of the
repository and replaces the previous results for that category alone. Two uploads sharing a category
leave you with whichever ran last. The first tool's findings then vanish from the Security tab
without a word. Sonatype's action sets its own category, so naming `llmsectest` on the other upload
keeps them apart.

**`continue-on-error` on both scans, one gate at the end.** The Sonatype evaluation fails the step
when a policy action says fail. `fail-on-policy-warnings` extends that to warnings. LLMSecTest exits
non-zero on a finding or on probes it could not deliver. Letting each step record its outcome and
deciding afterwards keeps both reports uploaded, whatever either tool found.

**`application-id` must exist in Lifecycle**, or Automatic Applications must be enabled on your IQ
Server. With automatic creation on, the evaluation creates the application under the
`organization-id` you pass. Without it, an unknown id fails the step before anything is scanned.

## Where the two overlap: your dependencies

Both tools read your manifests. They answer different questions about them.

Sonatype Lifecycle matches each component against Sonatype's own data and applies your policy:
known vulnerabilities, licence obligations, component age and popularity. A team that pays for
Lifecycle keeps it as the authority in this layer. `enable-reachability` narrows JVM findings to the
method signatures your code reaches.

LLMSecTest's LLM04 Supply Chain scan reads the manifests themselves and reports structural weakness.
Run against this project's own tree on 2026-12-02 it produced eight findings, every one of this
shape:

```
[LLM04] [version range has no upper bound] httpx (pyproject.toml):
'httpx' specifies '>=0.27' with no upper bound, admitting an unvetted
future major release.
  → Add an upper bound (e.g. 'httpx>=X,<Y') or pin exactly.
```

That finding has no vulnerability behind it. It describes a door left open for a release nobody has
reviewed, which Lifecycle reports once the bad version exists and lands in its data. The two views
complement each other. One tells you what is wrong today. The other tells you what you have agreed
to accept tomorrow.

Add `--osv` to query [OSV.dev](https://osv.dev/) for published advisories against pinned versions,
which needs no key:

```bash
llmsectest --repo . --osv --sarif-output results/llmsectest-deps.sarif
```

Teams with a Lifecycle licence usually keep Sonatype as the vulnerability authority here. They use
`--repo` without `--osv` for the structural half.

## SBOMs from both sides

Sonatype's `fetch-sbom` action pulls the CycloneDX SBOM that Lifecycle produced for an evaluation,
keyed by the `scan-id` the evaluate step outputs:

```yaml
      - name: Fetch SBOM
        uses: sonatype/actions/fetch-sbom@v1
        if: ( success() || failure() ) && steps.sonatype.outputs.scan-id
        with:
          iq-server-url: https://your.lifecycle.server
          username: ${{ secrets.LIFECYCLE_USERNAME }}
          password: ${{ secrets.LIFECYCLE_PASSWORD }}
          application-id: your-app
          scan-id: ${{ steps.sonatype.outputs.scan-id }}
          sbom-standard: cyclonedx
          sbom-version: 1.5
          sbom-format: json
          artifact-name: your-app-sbom.json
```

LLMSecTest writes a CycloneDX SBOM of the same dependencies without a server:

```bash
llmsectest --sbom --repo .
```

The Sonatype SBOM carries Lifecycle's policy verdicts and its own component data. The LLMSecTest one
carries what the manifests declare. Use Sonatype's where you have it. Use the offline one where a
build has no Lifecycle instance to talk to.

## Reading the two reports side by side

| | Sonatype Lifecycle | LLMSecTest |
|---|---|---|
| The subject of a finding | a component in your dependency tree | a probe your running application answered |
| SARIF level | the policy action's threat level | the probe's own level |
| Numeric severity | the component's own score | `security-severity`, a CVSS v4.0 base score per OWASP category |
| Category tag | the Sonatype policy that fired | `owasp-category`, `owasp-name`, `owasp-edition`, plus `cwe` |
| Compliance mapping | licence and policy obligations | `compliance-frameworks` and `compliance-controls` per rule |

LLMSecTest's LLM04 rule carries `security-severity` 9.5 with the vector
`CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H`, and the CWEs CWE-1329, CWE-829 and
CWE-494. GitHub reads `security-severity` to place a finding in its own severity bands, so a
structural supply-chain finding and a Lifecycle policy violation sort together in the Security tab.

Each LLMSecTest rule also carries the frameworks it serves (EU AI Act, NIST AI RMF, ISO/IEC 42001,
ISO/IEC 27001, NIST CSF 2.0, SOC 2) and the control ids inside them, so one finding answers both
"what broke" and "which control that was". Run `llmsectest --check` for the full map.

## Try it without a Lifecycle instance

The LLMSecTest half of this pipeline runs offline in under a second:

```bash
pip install llmsectest
llmsectest --target demo-defended --sarif-output results/llmsectest.sarif
```

That scans a built-in hardened demo app and prints which OWASP categories it exercised and what
input each skipped one needs. The resulting SARIF has the same shape your real scan produces, which
makes it a cheap way to test the upload step before you point anything at your own application.

## GitLab and Jenkins

Sonatype ships its own plugins for both. The two-scanner pattern stays the same: one scan per job,
separate report files, one gate at the end. The mechanics of each system (artifact handling,
`reports:sarif` needing GitLab Ultimate, `recordIssues` for Jenkins) are covered in
[CI/CD integration](ci.md). Add the Sonatype step beside the LLMSecTest step and keep the reports
apart.
