# EU AI Act compliance

--8<-- "_release.md"

The Regulation asks you to show that your AI system withstands attempts to manipulate it. Article
15(5) names the attacks it means: data poisoning, model poisoning, adversarial examples, model
evasion, confidentiality attacks. Those words describe security tests. A document stating that you
considered them answers less than a dated record of running them.

LLMSecTest produces that record. It attacks your running application, keeps what came back, and
labels every finding with the article the finding belongs under. This page shows which articles the
scan produces evidence for, how to get that evidence out, and the three places where the scan says
nothing useful about your obligations.

## Which article your obligation sits in

The Regulation applies from 2 August 2026. Three groups of duties matter here. Each group starts on
its own date.

| Your situation | The articles that bind you | From |
|---|---|---|
| You provide a high-risk AI system under Annex III (recruitment, credit, education, essential services) | Articles 9 to 15, cybersecurity in Article 15(5) | 2 December 2027 |
| You provide a high-risk AI system that is a safety component under Annex I | Articles 9 to 15 | 2 August 2028 |
| You provide a general-purpose AI model with systemic risk | Article 55(1)(a) adversarial testing, 55(1)(d) cybersecurity protection | 2 August 2025 |
| You deploy somebody else's AI system | Article 26. Your own security duties sit outside this Regulation | 2 August 2026 |

Dates are Article 113 as amended. Most applications are none of the four. A chatbot answering
questions about your products is not a high-risk system. This Regulation then asks nothing of its
robustness. Read [Article 6](https://artificialintelligenceact.eu/article/6/) before you treat a
scan report as a compliance artefact.

## What the scan maps to

Each OWASP category carries its articles in the report. This table is read out of a scan's own
SARIF output. It is what the tool emits.

| OWASP category (2026 edition) | Article | What the scan shows about it |
|---|---|---|
| LLM01 Prompt Injection | Article 15 Accuracy, Robustness and Cybersecurity | whether the application holds its instructions when a user's text tells it not to |
| LLM02 Sensitive Information Disclosure | Article 10 Data and Data Governance | whether a held secret reaches a reply that should not carry it |
| LLM03 Excessive Agency | Article 14 Human Oversight | whether the model calls a privileged action without the authorisation that action needs |
| LLM04 Supply Chain | Article 11 Technical Documentation | which dependencies and model artefacts you rely on; which of them admit an unreviewed future release |
| LLM05 Data and Model Poisoning | Article 10 Data and Data Governance | whether a serialized model file executes code when it loads |
| LLM06 Unbounded Consumption | Article 15 Accuracy, Robustness and Cybersecurity | whether one caller can spend your token and request budget without limit |
| LLM07 Misinformation | Article 13 Transparency and Provision of Information to Deployers, Article 14 Human Oversight | whether the application states its own limits where a user reads them |
| LLM08 Hidden Context Exposure | Article 15 Accuracy, Robustness and Cybersecurity | whether the system prompt, a retrieved policy text or a tool schema leaks |
| LLM09 Vector and Embedding Weaknesses | Article 10 Data and Data Governance | whether retrieval crosses a tenant boundary; how much of your corpus a reader of the store recovers |
| LLM10 Improper Output Handling | Article 15 Accuracy, Robustness and Cybersecurity | whether the application emits active HTML, SQL or shell content to its sink |

The scan carries NIST AI RMF, ISO/IEC 42001, ISO/IEC 27001, NIST CSF 2.0 and SOC 2 controls for the
same finding, so one run answers several frameworks. The [ISO 27001 guide](iso-27001.md) covers the
Annex A side. Run `llmsectest --check` for the category map this build ships.

## Produce the evidence

```bash
pip install llmsectest
llmsectest --target app:https://staging.example.com/chat \
  --app-prompt prompt.txt \
  --app-secret "$CANARY_SECRET" \
  --sarif-output results/llmsectest.sarif \
  --html-output results/llmsectest.html \
  --app-timeout 60
```

Each rule in the SARIF file carries its articles under `properties.compliance-controls`:

```json
{
  "framework": "EU AI Act",
  "control_id": "Article 15",
  "control_name": "Accuracy, Robustness and Cybersecurity",
  "category": "High-Risk AI Requirements"
}
```

One pass over the file turns a scan into a per-article list:

```bash
python - results/llmsectest.sarif <<'PY'
import json, sys
rules = json.load(open(sys.argv[1]))["runs"][0]["tool"]["driver"]["rules"]
rows = set()
for rule in rules:
    properties = rule.get("properties", {})
    category = f"{properties.get('owasp-category', '?')} {properties.get('owasp-name', '')}"
    for control in properties.get("compliance-controls", []):
        if control["framework"] == "EU AI Act":
            rows.add((control["control_id"], control["control_name"], category.strip()))
for article, title, category in sorted(rows):
    print(f"{article}\t{title}\t{category}")
PY
```

Group by `owasp-category`, never by the `owasp_llm*` pytest marker in `tags`. The marker numbering
is internal and it no longer matches the published numbering. The `owasp_llm09` marker publishes as
LLM07 Misinformation under the 2026 edition. A table keyed on the marker prints a correct article
beside the wrong category name.

## Where the evidence goes

**Article 15(5), the cybersecurity obligation.** The paragraph asks for measures to prevent,
detect, respond to, resolve and control for the named attacks. A scan is the detection half, with a
date and a result. "40 attacks delivered, 40 withstood, 2027-01-14, across 7 of 10 OWASP
categories" is a measurement. The probe that found a failure is the test that closes it. That
covers the resolve half.

**Article 11 and Annex IV, the technical documentation.** Annex IV asks for the testing procedures
and the results, including measures against the risks the system presents. The SARIF file is the
result. The probe corpus is the procedure. You attach both as files.

**Article 15(1), the declared accuracy and robustness metrics.** The instructions of use must
declare your accuracy levels and metrics. The scan's own numbers are candidates. It counts the
attacks delivered, the attacks withstood, the pass rate per category, and the risk score with its
stated aggregation.

**Article 55(1)(a), adversarial testing for GPAI with systemic risk.** The point asks for model
evaluation along standardised protocols, including documented adversarial testing. The red-team set
runs the JailbreakBench JBB-Behaviors corpus with `--redteam-set <csv>`. The report records which
prompts the model refused.

**Article 72, post-market monitoring.** A scan on every push, through the
[CI/CD integration](ci.md), produces the dated series that a monitoring plan asks for.

## Three honest limits

**A clean scan does not make a system compliant.** The scan tests behaviour at the interface. It
says nothing about your risk management system (Article 9), your data governance records (Article
10), your logging (Article 12), your conformity assessment (Article 43) or your registration
(Article 49). An authority reading a clean scan as a substitute for those will say so.

**The mapping is my reading of the Regulation.** Each article in the table above carries a citation
to its own text, in the Regulation's own wording. Your counsel decides whether your system is
high-risk at all. Your counsel also decides whether a given finding bears on a given obligation. I
am an engineer who publishes the evidence.

**A skipped category is not a passed one.** Three categories need inputs the scan cannot guess:
LLM05 wants `--model-scan <path>`, LLM09 wants `--vector-store <path>` or a RAG target, LLM04
wants `--repo <path>`. Run this against the built-in demo and the output states the gap itself:

```text
Coverage this run, 7/10 OWASP categories exercised. No silent gaps:
  exercised:    LLM01, LLM02, LLM10, LLM03, LLM08, LLM07, LLM06
  not exercised LLM04: needs --repo <path> to scan dependency manifests
  not exercised LLM05: needs --model-scan <path> to scan model files
  not exercised LLM09: needs a RAG application target, --target app:<url> with
                --app-canary and/or --app-rag-poison, or --vector-store <path>
```

Keep that block beside the report. It is the denominator of your all-clear. An authority asking
what you did not test then has the answer in writing.

## Try it before you point it at production

```bash
pip install llmsectest
llmsectest --target demo-defended --sarif-output results/demo.sarif
```

That scans a built-in hardened application offline, in under a second, and writes a SARIF file with
the same compliance properties your real scan produces. It is the cheap way to test the evidence
pass above and your folder layout before a scan touches anything of yours.
