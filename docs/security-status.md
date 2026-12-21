# Security status

2 finding(s), each CVE counted once: 0 Critical, 1 High, 0 Medium, 1 Low.

Release `v1.0.0.28`, published as `ghcr.io/jaturu/omada-release-watch:v1.0.0.28` and `ghcr.io/jaturu/omada-release-watch:latest`.
Manifest list `sha256:8cb27c0e33445e727930d1d181c8c578120abd58754b8d307a5ebbe824f84ae7`.
Re-scanned 2026-12-21 17:55 UTC against a vulnerability database built 2026-12-20 06:18 UTC.

This page is regenerated on a schedule from the CycloneDX SBOM attached to the published image, so it reflects what the scanners know now rather than what they knew at build time. It is generated output and is not signed. The per-release pages under Releases are the build-time snapshots and do not change.

Findings never block a release. A High or Critical finding with a fix available opens a GitHub issue, which closes once a re-scan no longer finds it.

## Compared with stock Python images

Each image scanned by Grype in the same run, against the same database, linux/amd64, each CVE counted once.

| Image | Critical | High | Medium | Low |
|---|---|---|---|---|
| omada-release-watch v1.0.0.28 | 0 | 1 | 0 | 1 |
| cgr.dev/chainguard/python:latest | 0 | 1 | 2 | 2 |
| python:3.13-alpine | 0 | 4 | 8 | 2 |
| python:3.13-slim | 2 | 20 | 41 | 8 |

## Findings

| CVE | Severity | Packages | Platforms | Fixed in |
|---|---|---|---|---|
| CVE-2026-146837 | High | glibc-2.44 2.44-r35 | linux-amd64, linux-arm64 | No fix available |
| CVE-2026-145112 | Low | glibc-2.44 2.44-r35 | linux-amd64, linux-arm64 | No fix available |
