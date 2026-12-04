import json
from pathlib import Path

import pytest

from scripts.render_release_report import PlatformSummary, summarize_platform
from scripts.rescan_status import (
    badge,
    comparison_table,
    fixable,
    grype_counts,
    issue,
    main,
    render_status,
    replace_block,
    unique_findings,
    verdict,
)

# --- Helpers ------------------------------------------------------------------


def _summary(slug="linux-amd64", **overrides):
    defaults = {
        "slug": slug,
        "digest": "sha256:aaa",
        "sbom": {"total": 3, "by_type": {"library": 3}},
        "grype": _grype([]),
        "trivy": {"by_severity": {}, "findings": [], "scanned": ""},
    }
    defaults.update(overrides)
    return PlatformSummary(**defaults)


def _finding(vuln_id, severity, packages=("pkg 1.0",), fix=""):
    return {"id": vuln_id, "severity": severity, "packages": list(packages), "fix": fix}


def _grype(findings, suppressed=None):
    return {
        "by_severity": {},
        "findings": findings,
        "suppressed": suppressed or [],
        "scanned": "2026-08-05 10:28 UTC",
        "db_built": "2026-08-05 07:04 UTC",
    }


def _match(vuln_id, severity, name, version="1.0", kind="apk", fix=()):
    return {
        "vulnerability": {"id": vuln_id, "severity": severity, "fix": {"versions": list(fix)}},
        "artifact": {"name": name, "version": version, "type": kind},
    }


# --- Counting: each CVE once ----------------------------------------------------


def test_one_cve_in_two_packages_on_two_platforms_counts_once():
    """Five OpenSSL CVEs across libcrypto3 and libssl3 on two platforms read
    as twenty before. Each is one problem."""
    shared = _finding("CVE-1", "High", ["libcrypto3 3.5", "libssl3 3.5"])
    summaries = [
        _summary("linux-amd64", grype=_grype([shared])),
        _summary("linux-arm64", grype=_grype([shared])),
    ]
    found = unique_findings(summaries)
    assert len(found) == 1
    assert found[0]["platforms"] == ["linux-amd64", "linux-arm64"]
    assert found[0]["packages"] == ["libcrypto3 3.5", "libssl3 3.5"]


def test_grype_and_trivy_reporting_the_same_cve_counts_once():
    summary = _summary(grype=_grype([_finding("CVE-1", "Medium")]))
    summary.trivy = {"by_severity": {}, "findings": [_finding("CVE-1", "High", fix="2.0")], "scanned": ""}
    found = unique_findings([summary])
    assert len(found) == 1
    assert found[0]["severity"] == "High"
    assert found[0]["fix"] == "2.0"


def test_verdict_is_clean_when_nothing_is_found():
    assert verdict([_summary()]) == "No findings."


def test_verdict_lists_counts_per_severity():
    out = verdict([_summary(grype=_grype([
        _finding("CVE-1", "High"), _finding("CVE-2", "Medium"), _finding("CVE-3", "Medium"),
    ]))])
    assert out == "3 finding(s), each CVE counted once: 0 Critical, 1 High, 2 Medium, 0 Low."


def test_verdict_ignores_suppressed_findings():
    """A suppression is a decision already taken, listed but not counted."""
    suppressed = [{
        "id": "CVE-1", "severity": "High", "package": "python", "version": "3.13.14",
        "rules": ["CVE-1"], "reason": "unreachable", "fix": "3.15.0",
    }]
    assert verdict([_summary(grype=_grype([], suppressed=suppressed))]) == "No findings."


# --- The badge -------------------------------------------------------------------


def test_badge_is_green_with_no_findings():
    assert badge([_summary()]) == {
        "schemaVersion": 1,
        "label": "vulnerabilities",
        "message": "0 critical, 0 high, 0 medium",
        "color": "brightgreen",
    }


@pytest.mark.parametrize(
    "severity,color",
    [("Critical", "red"), ("High", "orange"), ("Medium", "yellow"), ("Low", "brightgreen")],
)
def test_badge_color_follows_the_worst_finding(severity, color):
    assert badge([_summary(grype=_grype([_finding("CVE-1", severity)]))])["color"] == color


def test_badge_counts_unique_cves():
    shared = _finding("CVE-1", "High", ["libcrypto3 3.5", "libssl3 3.5"])
    out = badge([_summary("linux-amd64", grype=_grype([shared])),
                 _summary("linux-arm64", grype=_grype([shared]))])
    assert out["message"] == "0 critical, 1 high, 0 medium"


# --- Issues: only what someone can fix ---------------------------------------------


def test_fixable_keeps_high_and_critical_with_a_fix():
    doc = {"matches": [
        _match("CVE-1", "High", "libssl3", fix=["3.5.10"]),
        _match("CVE-2", "High", "libssl3"),
        _match("CVE-3", "Medium", "libssl3", fix=["3.5.10"]),
        _match("CVE-4", "Critical", "urllib3", kind="python", fix=["2.9.0"]),
    ]}
    assert [(f["id"], f["packages"]) for f in fixable([doc])] == [
        ("CVE-1", ["libssl3 1.0"]), ("CVE-4", ["urllib3 1.0"]),
    ]


def test_fixable_collapses_platforms_and_packages():
    """One OpenSSL CVE in libssl3 and libcrypto3 on two platforms is one fix."""
    doc = {"matches": [
        _match("CVE-1", "High", "libssl3", fix=["3.5.10"]),
        _match("CVE-1", "High", "libcrypto3", fix=["3.5.10"]),
    ]}
    found = fixable([doc, doc])
    assert len(found) == 1
    assert found[0]["packages"] == ["libcrypto3 1.0", "libssl3 1.0"]
    assert issue(found[0], "v1")["title"] == "CVE-1 in libcrypto3, libssl3"


def test_issue_title_carries_no_version():
    """The workflow matches open issues by title, so a version bump in the
    finding must not open a second issue."""
    item = fixable([{"matches": [_match("CVE-1", "High", "urllib3", "2.8.0", "python", ["2.9.0"])]}])[0]
    out = issue(item, "v1.1.0-1")
    assert out["title"] == "CVE-1 in urllib3"
    assert "pip-compile" in out["body"]
    assert "2.9.0" in out["body"]


def test_issue_for_a_wolfi_package_says_to_rebuild():
    item = fixable([{"matches": [_match("CVE-1", "High", "libssl3", fix=["3.5.10-r0"])]}])[0]
    assert "rebuilds" in issue(item, "v1")["body"]


def test_grype_counts_each_cve_once():
    doc = {"matches": [
        _match("CVE-1", "High", "libssl3"), _match("CVE-1", "High", "libcrypto3"),
        _match("CVE-2", "Low", "busybox"),
    ]}
    assert grype_counts(doc) == {"Critical": 0, "High": 1, "Medium": 0, "Low": 1}


# --- Rendering ----------------------------------------------------------------


def test_render_status_names_the_release_and_when_it_was_checked():
    out = render_status(
        image="docker.io/jaturu/omada-release-watch",
        tag="v1.0.0-4",
        index_digest="sha256:index",
        summaries=[_summary()],
    )
    assert "v1.0.0-4" in out
    assert "docker.io/jaturu/omada-release-watch" in out
    assert "2026-08-05 10:28 UTC" in out
    assert "sha256:index" in out


def test_render_status_leads_with_the_counts():
    out = render_status(
        image="img", tag="v1", index_digest="sha256:i",
        summaries=[_summary(grype=_grype([_finding("CVE-1", "High")]))],
    )
    assert "1 High" in "\n".join(out.splitlines()[:4])


def test_render_status_says_findings_never_block():
    out = render_status(image="img", tag="v1", index_digest="sha256:i", summaries=[_summary()])
    assert "not signed" in out
    assert "never block" in out


def test_render_status_shows_the_comparison():
    counts = {"Critical": 1, "High": 14, "Medium": 17, "Low": 3}
    out = render_status(
        image="img", tag="v1", index_digest="sha256:i", summaries=[_summary()],
        comparison=[("python:3.13-alpine", counts)],
    )
    assert "| python:3.13-alpine | 1 | 14 | 17 | 3 |" in out


def test_render_status_shows_a_fix_becoming_available_for_a_suppression():
    suppressed = [{
        "id": "CVE-2026-15308", "severity": "High", "package": "python", "version": "3.13.14",
        "rules": ["CVE-2026-15308"], "reason": "no 3.13 backport available", "fix": "3.13.15",
    }]
    out = render_status(
        image="img", tag="v1", index_digest="sha256:i",
        summaries=[_summary(grype=_grype([], suppressed=suppressed))],
    )
    assert "3.13.15" in out
    assert "CVE-2026-15308" in out


def test_render_status_escapes_scanner_text():
    out = render_status(
        image="img", tag="v1", index_digest="sha256:i",
        summaries=[_summary(grype=_grype([_finding("CVE-1", "High", ["evil | <img src=x>"])]))],
    )
    assert "<img" not in out


def test_render_status_is_stable_for_identical_input():
    """The workflow commits only when the file changes, so equal scans must
    produce byte-identical output."""
    args = dict(image="img", tag="v1", index_digest="sha256:i", summaries=[_summary()])
    assert render_status(**args) == render_status(**args)


# --- End to end against a real re-scan ----------------------------------------


@pytest.fixture
def report_dir():
    return Path(__file__).parent / "fixtures" / "reports"


def _main_args(report_dir, tmp_path, *extra):
    return [
        "--image", "docker.io/jaturu/omada-release-watch",
        "--tag", "v1.0.0-4",
        "--index-digest", "sha256:index",
        "--reports-dir", str(report_dir),
        "--platform", "linux-amd64=sha256:amd",
        "--expect-platforms", "1",
        "--output", str(tmp_path / "status.md"),
        *extra,
    ]


def test_main_renders_from_real_reports(report_dir, tmp_path):
    assert main(_main_args(report_dir, tmp_path)) == 0
    body = (tmp_path / "status.md").read_text()
    assert "each CVE counted once" in body
    assert "CVE-2026-11940" in body


def test_main_refuses_a_missing_platform(report_dir, tmp_path):
    args = _main_args(report_dir, tmp_path)
    args[args.index("--expect-platforms") + 1] = "2"
    with pytest.raises(SystemExit) as excinfo:
        main(args)
    assert excinfo.value.code != 0


def test_main_writes_badge_issues_and_comparison(report_dir, tmp_path):
    reference = report_dir / "grype-report.linux-amd64.json"
    rc = main(_main_args(
        report_dir, tmp_path,
        "--badge", str(tmp_path / "status.json"),
        "--issues", str(tmp_path / "issues.json"),
        "--reference", f"python:3.13-alpine={reference}",
    ))
    assert rc == 0
    assert json.loads((tmp_path / "status.json").read_text())["label"] == "vulnerabilities"
    assert isinstance(json.loads((tmp_path / "issues.json").read_text()), list)
    body = (tmp_path / "status.md").read_text()
    assert "| omada-release-watch v1.0.0-4 |" in body
    assert "| python:3.13-alpine |" in body


def test_replace_block_swaps_only_between_the_markers():
    text = "intro\n<!-- security-table:start -->\nold\n<!-- security-table:end -->\nrest\n"
    out = replace_block(text, "new")
    assert out == "intro\n<!-- security-table:start -->\nnew\n<!-- security-table:end -->\nrest\n"
    assert replace_block(out, "new") == out


def test_replace_block_refuses_without_markers():
    with pytest.raises(ValueError):
        replace_block("no markers here", "new")


def test_comparison_table_leads_with_this_image_and_dates_the_scan():
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    out = comparison_table([("omada-release-watch v1", counts)], "2026-12-07 08:20 UTC")
    assert out.splitlines()[2] == "| omada-release-watch v1 | 0 | 0 | 0 | 0 |"
    assert "2026-12-07" in out


def test_main_rewrites_the_readme_table(report_dir, tmp_path):
    readme = tmp_path / "README.md"
    readme.write_text("# T\n<!-- security-table:start -->\nold\n<!-- security-table:end -->\n")
    reference = report_dir / "grype-report.linux-amd64.json"
    assert main(_main_args(
        report_dir, tmp_path, "--readme", str(readme),
        "--reference", f"python:3.13-alpine={reference}",
    )) == 0
    body = readme.read_text()
    assert "| python:3.13-alpine |" in body
    assert "old" not in body


def test_summarize_platform_still_reads_the_fixture(report_dir):
    summary = summarize_platform(
        slug="linux-amd64",
        digest="sha256:amd",
        sbom=json.loads((report_dir / "sbom.cyclonedx.linux-amd64.json").read_text()),
        grype=json.loads((report_dir / "grype-report.linux-amd64.json").read_text()),
        trivy=json.loads((report_dir / "trivy-report.linux-amd64.json").read_text()),
    )
    # Every suppression carries a fix version today, all on the 3.15 line.
    assert all(s["fix"] for s in summary.grype["suppressed"])
