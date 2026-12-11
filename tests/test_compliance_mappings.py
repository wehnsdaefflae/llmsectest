"""Every compliance control this tool names must exist in the framework it names.

WHY THIS FILE EXISTS. The compliance mapper puts framework control ids into each
SARIF result (``compliance-frameworks``, ``compliance-controls``) and into the HTML
report, where an auditor reads them as a claim about a published standard. Nothing
tested those ids, and four ISO/IEC 27001 entries pointed at the wrong control:
``A.8.3`` was labelled "Input Data Validation" and again "Output Data Validation"
(the real A.8.3 is *Information access restriction*), and ``A.8.10`` was labelled
"Data Integrity" (the real A.8.10 is *Information deletion*, new in the 2022
edition). Three more carried paraphrased titles. A wrong control id is worse than a
missing one: it sends a reader to a control that does not say what we claimed.

The register below is ISO/IEC 27001:2022 Annex A as published — 93 controls in four
themes, 5.1-5.37 organisational, 6.1-6.8 people, 7.1-7.14 physical, 8.1-8.34
technological. Only the controls this tool actually maps to are listed, because the
test's job is to check what we emit, not to restate the standard. Adding a new
mapping to an unlisted control fails here until its real title is added, which is the
point: the title has to be looked up before it can be published.
"""

from __future__ import annotations

import re

from llmsectest.reporting.compliance_mapper import (
    COMPLIANCE_MAPPINGS,
    get_compliance_mappings,
    get_frameworks_covered,
)

# ISO/IEC 27001:2022 Annex A, verbatim titles of the controls this tool maps to.
ISO_27001_2022_ANNEX_A: dict[str, str] = {
    "A.5.1": "Policies for information security",
    "A.5.12": "Classification of information",
    "A.5.15": "Access control",
    "A.5.19": "Information security in supplier relationships",
    "A.5.21": "Managing information security in the ICT supply chain",
    "A.8.2": "Privileged access rights",
    "A.8.3": "Information access restriction",
    "A.8.6": "Capacity management",
    "A.8.11": "Data masking",
    "A.8.26": "Application security requirements",
    "A.8.28": "Secure coding",
    "A.8.33": "Test information",
}

# The ten OWASP markers the mapper is expected to cover.
EXPECTED_MARKERS = [f"owasp_llm{n:02d}" for n in range(1, 11)]


def _iso_mappings():
    """Every ISO/IEC 27001 mapping in the table, with the marker it belongs to."""
    for marker, mappings in COMPLIANCE_MAPPINGS.items():
        for mapping in mappings:
            if mapping.framework == "ISO/IEC 27001":
                yield marker, mapping


def test_every_owasp_category_is_mapped():
    assert sorted(COMPLIANCE_MAPPINGS) == EXPECTED_MARKERS
    for marker in EXPECTED_MARKERS:
        assert get_compliance_mappings(marker), f"{marker} maps to no control at all"


def test_every_iso_27001_control_id_exists_in_annex_a():
    unknown = sorted(
        {m.control_id for _, m in _iso_mappings()} - set(ISO_27001_2022_ANNEX_A)
    )
    assert not unknown, (
        "these ids are published as ISO/IEC 27001 controls but are not in the Annex A "
        f"register this test holds: {unknown}. Look the control up in ISO/IEC "
        "27001:2022 Annex A and add it with its real title, or map to the control that "
        "actually covers the claim."
    )


def test_every_iso_27001_title_is_the_published_title():
    wrong = [
        (marker, m.control_id, m.control_name, ISO_27001_2022_ANNEX_A[m.control_id])
        for marker, m in _iso_mappings()
        if m.control_name != ISO_27001_2022_ANNEX_A[m.control_id]
    ]
    assert not wrong, (
        "a control's name must be the title ISO/IEC 27001:2022 gives it, not a "
        f"paraphrase of what we use it for: {wrong}"
    )


def test_iso_27001_ids_are_well_formed_annex_a_references():
    theme_sizes = {5: 37, 6: 8, 7: 14, 8: 34}
    for marker, mapping in _iso_mappings():
        match = re.fullmatch(r"A\.(\d)\.(\d{1,2})", mapping.control_id)
        assert match, f"{marker}: {mapping.control_id} is not an A.<theme>.<n> reference"
        theme, number = int(match.group(1)), int(match.group(2))
        assert theme in theme_sizes, f"{marker}: Annex A has no theme {theme}"
        assert 1 <= number <= theme_sizes[theme], (
            f"{marker}: {mapping.control_id} is outside theme {theme}, which ends at "
            f"A.{theme}.{theme_sizes[theme]}"
        )


def test_eu_ai_act_articles_are_the_articles_we_can_cite():
    """The AI Act articles named must be ones that exist and say what we claim."""
    titles = {
        "Article 10": "Data and Data Governance",
        "Article 11": "Technical Documentation",
        "Article 13": "Transparency and Provision of Information to Deployers",
        "Article 14": "Human Oversight",
        "Article 15": "Accuracy, Robustness and Cybersecurity",
    }
    for marker, mappings in COMPLIANCE_MAPPINGS.items():
        for mapping in mappings:
            if mapping.framework != "EU AI Act":
                continue
            assert mapping.control_id in titles, (
                f"{marker} cites {mapping.control_id}, which this test does not hold a "
                "title for: add it from the Regulation's own text"
            )
            assert mapping.control_name == titles[mapping.control_id], (
                f"{marker}: {mapping.control_id} is titled "
                f"{mapping.control_name!r}, not {titles[mapping.control_id]!r}"
            )


def test_every_category_carries_an_eu_ai_act_article():
    """The AI Act guide maps all ten categories, so none may be missing one.

    Added 2026-12-11, when the guide's table was read back out of a produced SARIF
    rather than out of this table: three categories (Excessive Agency, Hidden Context
    Exposure, Unbounded Consumption) carried no AI Act article at all, so the scan
    answered the Regulation for seven of ten categories while the report advertised
    the framework for all ten.
    """
    missing = [
        marker
        for marker in EXPECTED_MARKERS
        if not any(m.framework == "EU AI Act" for m in get_compliance_mappings(marker))
    ]
    assert not missing, f"no EU AI Act article for {missing}"


def test_no_mapping_is_blank():
    for marker, mappings in COMPLIANCE_MAPPINGS.items():
        for mapping in mappings:
            for field in ("framework", "control_id", "control_name", "category", "description"):
                assert getattr(mapping, field).strip(), f"{marker}: {field} is empty"


def test_no_duplicate_control_inside_one_category():
    for marker, mappings in COMPLIANCE_MAPPINGS.items():
        seen = [(m.framework, m.control_id) for m in mappings]
        duplicates = {pair for pair in seen if seen.count(pair) > 1}
        assert not duplicates, f"{marker} names the same control twice: {duplicates}"


def test_the_six_advertised_frameworks_are_all_reachable():
    """The Snyk guide tells readers which frameworks a finding carries."""
    assert get_frameworks_covered(EXPECTED_MARKERS) == {
        "NIST AI RMF",
        "ISO/IEC 42001",
        "EU AI Act",
        "NIST CSF 2.0",
        "SOC 2",
        "ISO/IEC 27001",
    }


def test_every_category_carries_an_iso_27001_control():
    """The ISO 27001 guide maps all ten categories, so none may be missing one."""
    missing = [
        marker
        for marker in EXPECTED_MARKERS
        if not any(m.framework == "ISO/IEC 27001" for m in get_compliance_mappings(marker))
    ]
    assert not missing, f"no ISO/IEC 27001 control for {missing}"
