# Security status

5 finding(s), each CVE counted once: 0 Critical, 2 High, 3 Medium, 0 Low.

Release `v1.0.0.30`, published as `ghcr.io/jaturu/omada-release-watch:v1.0.0.30` and `ghcr.io/jaturu/omada-release-watch:latest`.
Manifest list `sha256:ef4de0dd1f867721d43916a79a9f1e044b24eb0a286425425e718919e6c283a8`.
Re-scanned 2026-12-28 08:26 UTC against a vulnerability database built 2026-12-27 06:18 UTC.

This page is regenerated on a schedule from the CycloneDX SBOM attached to the published image, so it reflects what the scanners know now rather than what they knew at build time. It is generated output and is not signed. The per-release pages under Releases are the build-time snapshots and do not change.

Findings never block a release. A High or Critical finding with a fix available opens a GitHub issue, which closes once a re-scan no longer finds it.

## Compared with stock Python images

Each image scanned by Grype in the same run, against the same database, linux/amd64, each CVE counted once.

| Image | Critical | High | Medium | Low |
|---|---|---|---|---|
| omada-release-watch v1.0.0.30 | 0 | 2 | 3 | 0 |
| cgr.dev/chainguard/python:latest | 0 | 2 | 3 | 0 |
| python:3.13-alpine | 0 | 6 | 20 | 2 |
| python:3.13-slim | 2 | 22 | 68 | 8 |

## Findings

| CVE | Severity | Packages | Platforms | Fixed in |
|---|---|---|---|---|
| CVE-2026-154739 | High | sqlite-libs 3.55.0-r0 | linux-amd64, linux-arm64 | No fix available |
| CVE-2026-154740 | High | sqlite-libs 3.55.0-r0 | linux-amd64, linux-arm64 | No fix available |
| CVE-2026-152923 | Medium | sqlite-libs 3.55.0-r0 | linux-amd64, linux-arm64 | No fix available |
| CVE-2026-154741 | Medium | sqlite-libs 3.55.0-r0 | linux-amd64, linux-arm64 | No fix available |
| CVE-2026-154742 | Medium | sqlite-libs 3.55.0-r0 | linux-amd64, linux-arm64 | No fix available |
