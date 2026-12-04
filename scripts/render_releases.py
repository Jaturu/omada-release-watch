#!/usr/bin/env python3
"""Render docs/releases.md from the signed catalog.

Lists every artifact the catalog indexes, newest version first, with the
SHA256 recorded for it. The output depends only on the catalog, so an
unchanged catalog renders byte for byte the same page.
"""

from __future__ import annotations

import argparse
import sys
from itertools import groupby
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from omada_release_watch import bundle
from omada_release_watch.bundle import Outcome
from omada_release_watch.catalog import Catalog, parse_version
from scripts.render_release_report import cell

# Parentheses and spaces stay encoded so a URL cannot end the markdown link.
_URL_SAFE = ":/?&=%#~+,;@!$*'"


def link(text: str, url: Any) -> str:
    """A markdown link to an https URL, or plain text for anything else."""
    label = cell(text)

    if not isinstance(url, str) or urlsplit(url).scheme != "https":
        return label

    return f"[{label}]({quote(url, safe=_URL_SAFE)})"


def _version_key(version: str) -> tuple[int, ...]:
    try:
        return parse_version(version)
    except ValueError:
        return ()


def _row(record: dict[str, Any]) -> str:
    sha = record.get("sha256")
    digest = f"`{cell(sha)}`" if sha else "not recorded"
    recorded = cell(str(record.get("sha256_recorded_at") or "")[:10])
    filename = str(record.get("filename") or "unknown")

    cells = [
        cell(record.get("kind", "")),
        cell(record.get("platform", "")),
        cell(record.get("package", "")),
        cell(record.get("archive", "")),
        link(filename, record.get("download_url")),
        digest,
        recorded,
    ]
    return "| " + " | ".join(cells) + " |"


def render(data: dict[str, Any]) -> str:
    catalog = Catalog(data)
    records = catalog.query()

    # Stable order within a version, so a reordered catalog is not a change.
    records.sort(key=lambda r: (str(r.get("platform", "")), str(r.get("filename", ""))))
    records.sort(key=lambda r: _version_key(str(r.get("version", ""))), reverse=True)

    hashed = sum(1 for r in records if r.get("sha256"))
    versions = len({str(r.get("version", "")) for r in records})

    lines = [
        "# Releases",
        "",
        "Every artifact in the signed catalog, newest version first, with the SHA256 "
        "recorded when the catalog was built. This page is regenerated from "
        "`catalog.sigstore.json` each time a new catalog is published, after its "
        "signature is verified.",
        "",
        f"Catalog signed: {cell(catalog.updated or 'unknown')}",
        "",
        f"{len(records)} artifacts across {versions} versions, {hashed} with a recorded SHA256.",
        "",
        "A recorded hash shows the file has not changed since it was first seen. "
        "TP-Link publishes no checksums, so it cannot show the file is authentic. "
        "See [Catalog Format](catalog.md#sha256).",
        "",
        "To check a download by hand:",
        "",
        "```bash",
        "sha256sum <file>",
        "```",
    ]

    columns = "| Kind | Platform | Package | Archive | File | SHA256 | Recorded |"
    rule = "|---|---|---|---|---|---|---|"

    for version, group in groupby(records, key=lambda r: str(r.get("version", ""))):
        lines += ["", f"## {cell(version or 'unknown')}", "", columns, rule]
        lines += [_row(record) for record in group]

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, default=Path("catalog.sigstore.json"))
    parser.add_argument("--output", type=Path, default=Path("docs/releases.md"))
    args = parser.parse_args(argv)

    result = bundle.load(args.catalog)

    if result.outcome is not Outcome.VERIFIED or result.data is None:
        detail = f": {result.detail}" if result.detail else ""
        print(f"Catalog not verified ({result.outcome.value}){detail}", file=sys.stderr)
        return 1

    args.output.write_text(render(result.data), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
