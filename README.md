# Omada Release Watch

[![Vulnerabilities](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/Jaturu/omada-release-watch/main/docs/security-status.json)](docs/security-status.md)
[![Rescanned](https://img.shields.io/github/last-commit/Jaturu/omada-release-watch/main?path=docs%2Fsecurity-status.json&label=rescanned)](docs/security-status.md)
[![Signed](https://img.shields.io/badge/signed-cosign%20keyless-blue)](docs/supply-chain.md#verifying-a-release-by-hand)
[![Base](https://img.shields.io/badge/base-Wolfi%2C%20no%20shell-blue)](docs/supply-chain.md#wolfi-melange-and-apko)

<!-- security-table:start -->
| Image | Critical | High | Medium | Low |
|---|---|---|---|---|
| omada-release-watch v1.0.0.26 | 0 | 0 | 0 | 0 |
| cgr.dev/chainguard/python:latest | 0 | 0 | 1 | 1 |
| python:3.13-alpine | 1 | 14 | 17 | 3 |
| python:3.13-slim | 0 | 24 | 40 | 10 |

Known vulnerabilities, each CVE counted once, scanned by Grype on 2026-12-07 for linux/amd64. Re-scanned weekly and after every release. [Full findings](docs/security-status.md).
<!-- security-table:end -->

Omada Release Watch is a command line utility for querying TP-Link Omada Software Controller releases and fetching their artifacts.

Release information comes from a signed catalog built and published by a separate crawler. This tool only consumes it, and verifies the signature before trusting it.

The catalog is read locally, so queries are deterministic and repeatable and do not depend on TP-Link's pages being reachable or unchanged. Fetching an artifact does reach TP-Link, since that is where the file itself comes from.

---

# Why This Project Exists

TP-Link distributes Omada Software Controller releases across multiple sources:

- Official download pages
- TP-Link Business Community pre-release topics
- Platform-specific download links

Finding a particular release often requires manually searching multiple pages, while historical releases may disappear over time as pages are updated.

Omada Release Watch provides a repeatable workflow:

1. Obtain the published catalog.
2. Query it.
3. Fetch exactly one selected artifact, checked against the hash the catalog records.

Release discovery is deliberately not part of this tool. A single scheduled crawler builds the catalog, so TP-Link sees one consumer rather than one per user of this project.

---

# Features

- Query stable and pre-release controller versions.
- Distinguish Linux and Windows packages.
- Identify package and archive types independently.
- Query releases by:
  - latest version
  - version prefix
  - platform
  - package
  - archive
  - release kind
- List the whole catalog, newest first, with the recorded SHA256 of every artifact.
- Fetch exactly one selected artifact, checked against the hash the catalog records for it. When the catalog records none, the result says so rather than presenting a self-computed hash as a verified one.
- Record each fetched artifact's SHA256 in a `SHA256SUMS` file beside it, in the format `shasum -c` reads.
- Verify the catalog's signature on every run, reporting anything that does not check out.
- Refuse to fetch when catalog verification fails, unless told to proceed.
- Machine-readable JSON output.
- Human-readable console output.

---

# Installation

## Requirements

- Python 3.11 or newer
- requests
- sigstore
- PyYAML

Clone the repository:

```bash
git clone https://github.com/Jaturu/omada-release-watch.git
cd omada-release-watch
```

Install dependencies:

```bash
python -m pip install --require-hashes -r requirements.txt
```

Every pin carries a hash, so an install that cannot be verified fails instead of proceeding.

Create your local configuration from the example:

```bash
./omada-release-watch.py --example-config > config.yaml
```

`config.yaml` is local runtime state, gitignored and not tracked.

A clone comes with the published catalog, so there is nothing to download before the first query. `--refresh` fetches a newer one and writes it beside the published copy, and whichever carries the newer signed date answers queries.

## From a release wheel

Each [GitHub Release](https://github.com/Jaturu/omada-release-watch/releases) carries a wheel and its Sigstore bundle. The wheel installs an `omada-release-watch` command. This installs the newest one:

```bash
python -m pip install "$(curl -s https://api.github.com/repos/Jaturu/omada-release-watch/releases/latest | grep -o 'https://[^"]*\.whl"' | tr -d '"')"
omada-release-watch --refresh
```

For a specific release, give pip that release's wheel URL or a downloaded copy instead.

The wheel holds no catalog, so the first run needs `--refresh`, which writes it to the current directory. pip resolves the dependencies from PyPI. For the hash-pinned set the image uses, install the release tag's `requirements.txt` with `--require-hashes` first, then the wheel with `--no-deps`. [Verify the wheel](docs/supply-chain.md#verify-the-wheel) explains how to check it was built here.

---

# Quick Start

Show the version:

```bash
./omada-release-watch.py --version
```

Show where the catalog is and whether it verified:

```bash
./omada-release-watch.py
```

Download the current published catalog:

```bash
./omada-release-watch.py --refresh
```

Show the newest release in the catalog:

```bash
./omada-release-watch.py --latest
```

List every entry, newest first:

```bash
./omada-release-watch.py --all
```

Show only Linux packages:

```bash
./omada-release-watch.py --latest --platform linux
```

Show every 6.2 release:

```bash
./omada-release-watch.py --version-prefix 6.2
```

Update the catalog and fetch the newest stable Linux tarball, which is the common case:

```bash
./omada-release-watch.py --refresh --fetch --latest --kind stable --platform linux --package tgz
```

Fetch from the catalog already in place, without updating it first:

```bash
./omada-release-watch.py --fetch --latest --kind stable --platform linux --package tgz
```

Fetched files land in `downloads/`, and each one's SHA256 is appended to `downloads/SHA256SUMS`, so the directory can be re-checked later with `shasum -a 256 -c SHA256SUMS`.

---

# Container

The quickest way to the latest artifact is the wrapper in this repository. It needs only Docker, mounts the clone as `/data`, and runs as your own user so `downloads/` is yours:

```bash
git clone https://github.com/Jaturu/omada-release-watch.git
cd omada-release-watch
./fetch-latest.sh
```

With no arguments it fetches the stable Linux `tar.gz`. Any arguments replace those three filters:

```bash
./fetch-latest.sh --kind pre-release --platform windows --package exe
```

The image is built on [Wolfi](https://github.com/wolfi-dev) with melange and apko, and has no shell and no package manager. It runs as a non-root user and works from `/data`, where it looks for the catalog and for `config.yaml`. How it is built, signed and scanned is in [Supply Chain](docs/supply-chain.md).

No catalog is baked into the image, so refresh and query in one run:

```bash
docker run --rm ghcr.io/jaturu/omada-release-watch --refresh --latest
```

Mount a volume at `/data` to keep the catalog between runs. A named volume inherits the ownership the image set and needs nothing further. A host directory does not: the container writes as uid 100, which is real ownership on Linux, so the directory has to be writable by that uid or the run needs `--user`.

```bash
docker run --rm -v omada-catalog:/data ghcr.io/jaturu/omada-release-watch --refresh
```

A fetch writes into `downloads/` under `/data`. Without a mount for that path the artifact is removed along with the container, and a bind-mounted host directory has to be writable by the container's uid. `fetch-latest.sh` above handles both, so use it for fetching rather than the named volume.

Configuration is optional. Every setting has a default, and [`config.example.yaml`](omada_release_watch/config.example.yaml) shows what they are. The image prints the same file:

```bash
docker run --rm ghcr.io/jaturu/omada-release-watch --example-config > config.yaml
```

To change any of them, put a file named `config.yaml` in the volume. It is read automatically, and anything given on the command line still wins over it.

---

# The Catalog

The catalog is published as a single Sigstore bundle. That one file carries the catalog itself, a signature over it, the signing certificate, and a transparency log proof, so nothing needs to be placed alongside it.

The tool verifies it on every run against a pinned signing identity. When verification holds, nothing is printed. When it does not, the reason is reported and queries keep working, because a catalog you changed yourself is yours to change. Fetching is the exception: when verification fails, downloading an artifact the catalog chose needs `--allow-unverified`, since the catalog picks both the URL and the hash it is checked against. Turning verification off yourself is a decision rather than a failure, so the offline workflow is unaffected.

Verification can be turned off, which is the supported way to run without network access. Doing so is reported on every run rather than silently accepted.

## Releases and checksums

[Releases](docs/releases.md) lists every artifact in the catalog, newest first, with its download link and recorded SHA256. [shasums.txt](https://raw.githubusercontent.com/Jaturu/omada-release-watch/main/docs/shasums.txt) holds the same hashes in the format `sha256sum -c` reads. Both are regenerated each time a new catalog is published.

To check downloads without installing the tool, put shasums.txt in the same folder and run:

```bash
sha256sum -c --ignore-missing shasums.txt
```

On macOS, use `shasum -a 256 -c --ignore-missing shasums.txt`.

For details, see:

- [Catalog Verification](docs/verification.md)
- [Catalog Format](docs/catalog.md)

---

# Configuration

Omada Release Watch is configured using a YAML configuration file.

By default, the application looks for:

```text
config.yaml
```

The configuration file controls catalog location and verification, output formatting, query defaults, and fetch behavior.

For the complete configuration reference, see:

- [Configuration](docs/configuration.md)

---

# Architecture

Omada Release Watch implements an explicit acquisition workflow.

```text
Refresh (download the published catalog)
    ↓
Verify (signature and signer identity)
    ↓
Catalog
    ↓
Query
    ↓
Fetch
    ↓
Verify (SHA256)
```

Every step is something you ask for. Nothing updates itself.

For a detailed discussion of the architecture and design philosophy, see:

- [Architecture](docs/architecture.md)

---

# Command Line

Omada Release Watch provides separate command line workflows for updating the catalog, querying releases, fetching artifacts, and producing JSON output.

For complete command line documentation, see:

- [Command Line Interface](docs/cli.md)

---

# Documentation

Detailed documentation is available in the `docs/` directory:

- [Command Line Interface](docs/cli.md)
- [Configuration](docs/configuration.md)
- [Catalog Format](docs/catalog.md)
- [Catalog Verification](docs/verification.md)
- [Fetch Workflow](docs/fetch.md)
- [Supply Chain](docs/supply-chain.md)
- [Releases](docs/releases.md), every artifact in the catalog with its SHA256
- [Security Status](docs/security-status.md), findings against the current release, re-scanned weekly
- [Architecture](docs/architecture.md)

---

# Testing

```bash
python -m pip install --require-hashes -r requirements-dev.txt
pytest
```

Tests substitute the network and the signature verifier rather than reaching either one, so the suite runs offline.

Linting uses the same environment:

```bash
ruff check .
```

Continuous integration runs the suite on Python 3.11 and 3.13 with a 90% branch coverage floor, lints, and audits both lockfiles against known advisories.

---

# Contributing

Contributions, bug reports, and feature suggestions are welcome.

Please include sufficient detail to reproduce issues and describe the expected behavior.

---

# License

Omada Release Watch is licensed under the Apache License, Version 2.0. See the [LICENSE](LICENSE) file for the full text.


## Trademark Notice

Omada is a trademark or registered trademark of TP-Link Systems Inc.
This project is an independent open source utility intended to interact
with publicly available Omada release information. It is not affiliated
with, endorsed by, sponsored by, or approved by TP-Link Systems Inc.
