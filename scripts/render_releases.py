#!/usr/bin/env python3
"""Render docs/releases.md and docs/shasums.txt from the signed catalog.

The page lists every artifact the catalog indexes, newest version first, with
the SHA256 recorded for it. shasums.txt holds the same hashes in the format
`sha256sum -c` reads. Both depend only on the catalog, so an unchanged catalog
renders byte for byte the same files.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from omada_release_watch import bundle
from omada_release_watch.bundle import Outcome
from omada_release_watch.catalog import Catalog, parse_version
from scripts.render_release_report import cell

# Raw, so the link downloads the file rather than opening GitHub's viewer.
SUMS_URL = "https://raw.githubusercontent.com/Jaturu/omada-release-watch/main/docs/shasums.txt"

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


def ordered(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Newest version first, then a fixed order, so catalog order is not a change."""
    records = Catalog(data).query()
    records.sort(key=lambda r: (str(r.get("platform", "")), str(r.get("filename", ""))))
    records.sort(key=lambda r: _version_key(str(r.get("version", ""))), reverse=True)
    return records


def _row(record: dict[str, Any]) -> str:
    sha = record.get("sha256")
    digest = f"`{cell(sha)}`" if sha else "not recorded"
    recorded = cell(str(record.get("sha256_recorded_at") or "")[:10])
    filename = str(record.get("filename") or "unknown")
    return f"| {link(filename, record.get('download_url'))} | {digest} | {recorded} |"


def _sums_safe(filename: str) -> bool:
    """A name sha256sum would read back as the same plain file name."""
    return bool(filename) and not any(c in filename for c in "\n\r\\/")


def render_sums(data: dict[str, Any]) -> str:
    lines = [
        f"{r['sha256']}  {r['filename']}"
        for r in ordered(data)
        if isinstance(r.get("sha256"), str)
        and isinstance(r.get("filename"), str)
        and _sums_safe(r["filename"])
    ]
    return "".join(f"{line}\n" for line in lines)


def render(data: dict[str, Any]) -> str:
    records = ordered(data)
    updated = Catalog(data).updated
    hashed = sum(1 for r in records if r.get("sha256"))

    lines = [
        "# Releases",
        "",
        "Every artifact in the signed catalog, newest version first, with the SHA256 "
        "recorded when the catalog was built. This page and "
        f"[shasums.txt]({SUMS_URL}) are regenerated from `catalog.sigstore.json` "
        "each time a new catalog is published, after its signature is verified.",
        "",
        f"Catalog signed: {cell(updated or 'unknown')}",
        "",
        f"{len(records)} artifacts, {hashed} with a recorded SHA256.",
        "",
        "A recorded hash shows the file has not changed since it was first seen. "
        "TP-Link publishes no checksums, so it cannot show the file is authentic. "
        "See [Catalog Format](catalog.md#sha256).",
        "",
        "To check downloads, put shasums.txt in the same folder and run:",
        "",
        "```bash",
        "sha256sum -c --ignore-missing shasums.txt",
        "```",
        "",
        "On macOS, use `shasum -a 256 -c --ignore-missing shasums.txt`.",
        "",
        "| File | SHA256 | Recorded |",
        "|---|---|---|",
    ]
    lines += [_row(record) for record in records]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, default=Path("catalog.sigstore.json"))
    parser.add_argument("--output", type=Path, default=Path("docs/releases.md"))
    parser.add_argument("--sums", type=Path, default=Path("docs/shasums.txt"))
    args = parser.parse_args(argv)

    result = bundle.load(args.catalog)

    if result.outcome is not Outcome.VERIFIED or result.data is None:
        detail = f": {result.detail}" if result.detail else ""
        print(f"Catalog not verified ({result.outcome.value}){detail}", file=sys.stderr)
        return 1

    args.output.write_text(render(result.data), encoding="utf-8")
    args.sums.write_text(render_sums(result.data), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
