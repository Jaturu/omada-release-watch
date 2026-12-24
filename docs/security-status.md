# Security status

3 finding(s), each CVE counted once: 0 Critical, 1 High, 1 Medium, 1 Low.

Release `v1.0.0.29`, published as `ghcr.io/jaturu/omada-release-watch:v1.0.0.29` and `ghcr.io/jaturu/omada-release-watch:latest`.
Manifest list `sha256:42e8f49e610cc594434665ef936356a669f93a8bd9796a3dec7be22c98627c98`.
Re-scanned 2026-12-24 00:03 UTC against a vulnerability database built 2026-12-22 06:20 UTC.

This page is regenerated on a schedule from the CycloneDX SBOM attached to the published image, so it reflects what the scanners know now rather than what they knew at build time. It is generated output and is not signed. The per-release pages under Releases are the build-time snapshots and do not change.

Findings never block a release. A High or Critical finding with a fix available opens a GitHub issue, which closes once a re-scan no longer finds it.

## Compared with stock Python images

Each image scanned by Grype in the same run, against the same database, linux/amd64, each CVE counted once.

| Image | Critical | High | Medium | Low |
|---|---|---|---|---|
| omada-release-watch v1.0.0.29 | 0 | 1 | 1 | 1 |
| cgr.dev/chainguard/python:latest | 0 | 1 | 2 | 2 |
| python:3.13-alpine | 0 | 4 | 9 | 2 |
| python:3.13-slim | 2 | 20 | 50 | 8 |

## Findings

| CVE | Severity | Packages | Platforms | Fixed in |
|---|---|---|---|---|
| CVE-2026-146837 | High | glibc-2.44 2.44-r39 | linux-amd64, linux-arm64 | No fix available |
| CVE-2026-152923 | Medium | sqlite-libs 3.55.0-r0 | linux-amd64, linux-arm64 | No fix available |
| CVE-2026-145112 | Low | glibc-2.44 2.44-r39 | linux-amd64, linux-arm64 | No fix available |
