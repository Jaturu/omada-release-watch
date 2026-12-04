#!/usr/bin/env python3
"""Render the living security status of the current release.

The release report published with a version is a snapshot and never changes.
This page is rewritten on a schedule by re-scanning the SBOM already attached
to the published image, so it answers whether the current release is safe to
run today rather than what was known when it was built.

Findings never block anything. High and Critical ones with a fix available
are also written out as issues to file, since those are work someone can do.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from scripts.render_release_report import (
    SEVERITY_ORDER,
    PlatformSummary,
    cell,
    summarize_platform,
)

# Severities that get an issue when a fix exists. Lower ones stay on the page.
ISSUE_SEVERITIES = ("Critical", "High")
# Shown as columns, in this order. Anything else is counted under Other.
COLUMNS = ("Critical", "High", "Medium", "Low")


def _rank(severity: str) -> int:
    try:
        return SEVERITY_ORDER.index(severity)
    except ValueError:
        return len(SEVERITY_ORDER)


def unique_findings(summaries: list[PlatformSummary]) -> list[dict]:
    """One entry per CVE, however many packages, platforms or scanners hit it.

    Five OpenSSL CVEs in two packages on two platforms are five problems, and
    counting them as twenty made the page read worse than it was.
    """
    merged: dict[str, dict] = {}
    for summary in summaries:
        for scanner in (summary.grype, summary.trivy):
            for item in scanner["findings"]:
                entry = merged.setdefault(
                    item["id"],
                    {"id": item["id"], "severity": item["severity"],
                     "packages": [], "platforms": [], "fix": ""},
                )
                if _rank(item["severity"]) < _rank(entry["severity"]):
                    entry["severity"] = item["severity"]
                for package in item["packages"]:
                    if package not in entry["packages"]:
                        entry["packages"].append(package)
                if summary.slug not in entry["platforms"]:
                    entry["platforms"].append(summary.slug)
                if item["fix"] and not entry["fix"]:
                    entry["fix"] = item["fix"]
    for entry in merged.values():
        entry["packages"].sort()
        entry["platforms"].sort()
    return sorted(merged.values(), key=lambda e: (_rank(e["severity"]), e["id"]))


def count(findings: list[dict]) -> dict[str, int]:
    out = {name: 0 for name in COLUMNS}
    for item in findings:
        key = item["severity"] if item["severity"] in COLUMNS else "Other"
        out[key] = out.get(key, 0) + 1
    return out


def _count_line(counts: dict[str, int]) -> str:
    return ", ".join(f"{counts[name]} {name}" for name in COLUMNS)


def verdict(summaries: list[PlatformSummary]) -> str:
    """One line with the counts. Suppressed findings are decisions already
    recorded, so they are listed further down but not counted here."""
    findings = unique_findings(summaries)
    if not findings:
        return "No findings."
    return f"{len(findings)} finding(s), each CVE counted once: {_count_line(count(findings))}."


def scanned_at(summaries: list[PlatformSummary]) -> str:
    return next(
        (
            s.grype.get("scanned") or s.trivy.get("scanned")
            for s in summaries
            if s.grype.get("scanned") or s.trivy.get("scanned")
        ),
        "",
    )


def badge(summaries: list[PlatformSummary]) -> dict:
    """The counts in the shields.io endpoint schema, for the README badge.

    Freshness is a separate badge, read from the commit date of this file.
    """
    counts = count(unique_findings(summaries))
    message = ", ".join(f"{counts[n]} {n.lower()}" for n in ("Critical", "High", "Medium"))
    if counts["Critical"]:
        color = "red"
    elif counts["High"]:
        color = "orange"
    elif counts["Medium"]:
        color = "yellow"
    else:
        color = "brightgreen"
    return {"schemaVersion": 1, "label": "vulnerabilities", "message": message, "color": color}


def grype_counts(doc: dict) -> dict[str, int]:
    """Counts from one Grype report, each CVE once, for the comparison table."""
    seen: dict[str, str] = {}
    for match in doc.get("matches") or []:
        vuln = match.get("vulnerability") or {}
        vuln_id = vuln.get("id") or "unknown"
        severity = vuln.get("severity") or "Unknown"
        if vuln_id not in seen or _rank(severity) < _rank(seen[vuln_id]):
            seen[vuln_id] = severity
    return count([{"severity": s} for s in seen.values()])


def fixable(grype_docs: list[dict]) -> list[dict]:
    """High and Critical findings with a fix version, one per CVE.

    These are the ones someone can act on: bump a pinned Python package, or
    rebuild so the image picks up a fixed Wolfi package. One CVE in libssl3
    and libcrypto3 is one fix, so it is one entry naming both.
    """
    found: dict[str, dict] = {}
    for doc in grype_docs:
        for match in doc.get("matches") or []:
            vuln = match.get("vulnerability") or {}
            artifact = match.get("artifact") or {}
            severity = vuln.get("severity") or "Unknown"
            versions = (vuln.get("fix") or {}).get("versions") or []
            if severity not in ISSUE_SEVERITIES or not versions:
                continue
            entry = found.setdefault(vuln.get("id") or "unknown", {
                "id": vuln.get("id") or "unknown",
                "packages": [],
                "type": artifact.get("type") or "",
                "severity": severity,
                "fix": ", ".join(versions),
            })
            label = f"{artifact.get('name') or 'unknown'} {artifact.get('version') or ''}".strip()
            if label not in entry["packages"]:
                entry["packages"].append(label)
    for entry in found.values():
        entry["packages"].sort()
    return [found[k] for k in sorted(found)]


def issue(item: dict, tag: str) -> dict:
    """Title and body for one fixable finding. The title is the key the
    workflow matches open issues on, so it never carries a version."""
    names = [p.split(" ", 1)[0] for p in item["packages"]]
    title = f"{item['id']} in {', '.join(names)}"
    installed = ", ".join(f"`{p}`" for p in item["packages"])
    if item["type"] == "python":
        action = (
            f"Raise `{names[0]}` to {item['fix']} in the lockfile: "
            f"`pip-compile --generate-hashes --strip-extras --upgrade-package "
            f"{names[0]} --output-file requirements.txt requirements.in`. "
            "Dependabot may already have a pull request open for it. "
            "Merging to main publishes a new image."
        )
    elif item["type"] == "apk":
        action = (
            f"The fixed package is out, version {item['fix']}. Any merge to "
            "main rebuilds the image and picks it up."
        )
    else:
        action = f"A fix is available in {item['fix']}."
    body = "\n".join([
        f"The re-scan found {item['id']} ({item['severity']}) in "
        f"{installed} in release `{tag}`.",
        "",
        action,
        "",
        "This issue closes itself once a re-scan no longer finds it. "
        "Details are in [docs/security-status.md](../blob/main/docs/security-status.md).",
    ])
    return {"title": title, "body": body}


def render_status(
    image: str,
    tag: str,
    index_digest: str,
    summaries: list[PlatformSummary],
    comparison: list[tuple[str, dict[str, int]]] | None = None,
) -> str:
    checked = scanned_at(summaries)
    database = next((s.grype.get("db_built") for s in summaries if s.grype.get("db_built")), "")
    findings = unique_findings(summaries)

    out: list[str] = []
    out.append("# Security status")
    out.append("")
    out.append(verdict(summaries))
    out.append("")
    out.append(f"Release `{tag}`, published as `{image}:{tag}` and `{image}:latest`.")
    out.append(f"Manifest list `{index_digest}`.")
    if checked:
        line = f"Re-scanned {checked}"
        if database:
            line += f" against a vulnerability database built {database}"
        out.append(f"{line}.")
    out.append("")
    out.append(
        "This page is regenerated on a schedule from the CycloneDX SBOM "
        "attached to the published image, so it reflects what the scanners "
        "know now rather than what they knew at build time. It is generated "
        "output and is not signed. The per-release pages under Releases are "
        "the build-time snapshots and do not change."
    )
    out.append("")
    out.append(
        "Findings never block a release. A High or Critical finding with a "
        "fix available opens a GitHub issue, which closes once a re-scan no "
        "longer finds it."
    )

    if comparison:
        out.append("")
        out.append("## Compared with stock Python images")
        out.append("")
        out.append(
            "Each image scanned by Grype in the same run, against the same "
            "database, linux/amd64, each CVE counted once."
        )
        out.append("")
        out.append("| Image | " + " | ".join(COLUMNS) + " |")
        out.append("|---|" + "---|" * len(COLUMNS))
        for name, counts in comparison:
            out.append(f"| {cell(name)} | " + " | ".join(str(counts[c]) for c in COLUMNS) + " |")

    out.append("")
    out.append("## Findings")
    out.append("")
    if not findings:
        out.append("No findings.")
    else:
        out.append("| CVE | Severity | Packages | Platforms | Fixed in |")
        out.append("|---|---|---|---|---|")
        for item in findings:
            packages = ", ".join(cell(p) for p in item["packages"])
            platforms = ", ".join(cell(p) for p in item["platforms"])
            fix = cell(item["fix"]) if item["fix"] else "No fix available"
            out.append(
                f"| {cell(item['id'])} | {cell(item['severity'])} "
                f"| {packages} | {platforms} | {fix} |"
            )

    for summary in summaries:
        if not summary.grype["suppressed"]:
            continue
        out.append("")
        out.append(f"## Suppressed on {summary.slug}")
        out.append("")
        out.append(
            "Suppressed by `.grype-ignore.yaml`. A fix version appearing "
            "on a line this image can actually move to retires the "
            "suppression."
        )
        out.append("")
        out.append("| CVE | Severity | Package | Fixed in | Reason |")
        out.append("|---|---|---|---|---|")
        for item in summary.grype["suppressed"]:
            package = item["package"]
            if item["version"]:
                package = f"{package} {item['version']}"
            fix = cell(item["fix"]) if item["fix"] else "No fix available"
            reason = cell(item["reason"]) if item["reason"] else "No reason recorded"
            out.append(
                f"| {cell(item['id'])} | {cell(item['severity'])} "
                f"| {cell(package)} | {fix} | {reason} |"
            )

    out.append("")
    return "\n".join(out)


README_START = "<!-- security-table:start -->"
README_END = "<!-- security-table:end -->"


def comparison_table(comparison: list[tuple[str, dict[str, int]]], checked: str) -> str:
    """The comparison as the README shows it, between the two markers."""
    lines = ["| Image | " + " | ".join(COLUMNS) + " |", "|---|" + "---|" * len(COLUMNS)]
    for name, counts in comparison:
        lines.append(f"| {cell(name)} | " + " | ".join(str(counts[c]) for c in COLUMNS) + " |")
    lines.append("")
    when = f" on {checked[:10]}" if checked else ""
    lines.append(
        f"Known vulnerabilities, each CVE counted once, scanned by Grype{when} "
        "for linux/amd64. Re-scanned weekly and after every release. "
        "[Full findings](docs/security-status.md)."
    )
    return "\n".join(lines)


def replace_block(text: str, block: str) -> str:
    """Swap what sits between the README markers, refusing if they are missing."""
    start, end = text.find(README_START), text.find(README_END)
    if start < 0 or end < start:
        raise ValueError("README markers not found")
    return text[: start + len(README_START)] + "\n" + block + "\n" + text[end:]


def _load(path: Path) -> dict:
    return json.loads(path.read_text())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--index-digest", required=True)
    parser.add_argument("--reports-dir", required=True, type=Path)
    parser.add_argument(
        "--platform", action="append", required=True, metavar="SLUG=DIGEST"
    )
    parser.add_argument("--expect-platforms", type=int)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--badge", type=Path, help="Also write the counts as a shields.io endpoint JSON file.")
    parser.add_argument(
        "--reference", action="append", default=[], metavar="NAME=GRYPE_JSON",
        help="A stock image's Grype report, for the comparison table.",
    )
    parser.add_argument("--issues", type=Path, help="Write the issues to file as JSON.")
    parser.add_argument("--readme", type=Path, help="Rewrite the comparison table in this README.")
    args = parser.parse_args(argv)

    summaries = []
    grype_docs = {}
    for entry in args.platform:
        slug, _, digest = entry.partition("=")
        if not slug or not digest:
            parser.error(f"expected SLUG=DIGEST, got {entry!r}")
        grype_docs[slug] = _load(args.reports_dir / f"grype-report.{slug}.json")
        summaries.append(
            summarize_platform(
                slug=slug,
                digest=digest,
                sbom=_load(args.reports_dir / f"sbom.cyclonedx.{slug}.json"),
                grype=grype_docs[slug],
                trivy=_load(args.reports_dir / f"trivy-report.{slug}.json"),
            )
        )

    if args.expect_platforms is not None and len(summaries) != args.expect_platforms:
        parser.error(
            f"expected {args.expect_platforms} platforms, rendered "
            f"{len(summaries)}: {[s.slug for s in summaries]}"
        )

    comparison = []
    if args.reference:
        own = grype_docs.get("linux-amd64") or next(iter(grype_docs.values()))
        comparison.append((f"{args.image.rsplit('/', 1)[-1]} {args.tag}", grype_counts(own)))
        for entry in args.reference:
            name, _, path = entry.partition("=")
            if not name or not path:
                parser.error(f"expected NAME=GRYPE_JSON, got {entry!r}")
            comparison.append((name, grype_counts(_load(Path(path)))))

    body = render_status(args.image, args.tag, args.index_digest, summaries, comparison)
    if args.output:
        args.output.write_text(body)
    else:
        sys.stdout.write(body)
    if args.badge:
        args.badge.write_text(json.dumps(badge(summaries), indent=2) + "\n")
    if args.readme and comparison:
        table = comparison_table(comparison, scanned_at(summaries))
        args.readme.write_text(replace_block(args.readme.read_text(), table))
    if args.issues:
        issues = [issue(item, args.tag) for item in fixable(list(grype_docs.values()))]
        args.issues.write_text(json.dumps(issues, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
