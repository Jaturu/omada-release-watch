# Supply Chain

How the container image is built, what provenance material is published alongside it, why the pipeline is shaped the way it is, and how to verify a release either by hand or from automation.

---

# Overview

Releases are published to GHCR at `ghcr.io/jaturu/omada-release-watch`. The package is public, so every command in this document works without an account.

The image is a multi-platform manifest covering `linux/amd64` and `linux/arm64`. Each platform is built on a runner of its own architecture rather than under emulation.

Each release carries four kinds of provenance material:

| Material | Format | Where it lives |
|---|---|---|
| Signature | Sigstore bundle | OCI referrer on the manifest and on each platform image |
| SBOM attestation | SPDX from apko, in-toto, Cosign | OCI referrer on each platform image |
| Provenance attestation | SLSA, GitHub artifact attestations | OCI referrer on the manifest, and GitHub's attestation store |
| SBOM and scan reports | CycloneDX and raw JSON | OCI referrer on each platform image, and as GitHub Release assets |

Every release also has a GitHub Release carrying a rendered summary of the scans and the same report files as assets. See [Reading a release without registry tooling](#reading-a-release-without-registry-tooling).

Two SBOMs exist per release and that is intentional. The SPDX attestation is what apko recorded while assembling the image from its lock file, so it lists exactly the packages installed. The CycloneDX file attached with ORAS is what Syft found by reading the finished image, and it is the one the vulnerability scans were run against, published alongside the Grype and Trivy reports that share its format.

Every release also publishes `apko.lock.json`, which pins each Wolfi package by version and checksum. See [Reproducing the image](#reproducing-the-image).

The same run builds a pip wheel from the same source, signs it keyless with a Sigstore bundle beside it, records build provenance for it in GitHub's attestation store, and attaches both files to the GitHub Release. See [Verify the wheel](#verify-the-wheel).

---

# Authentication

None is needed. Every command below works anonymously.

---

# The pipeline

Defined in `.github/workflows/image.yml`. The image is built the way Wolfi and Chainguard build theirs: [melange](https://github.com/chainguard-dev/melange) turns this repository into an apk, and [apko](https://github.com/chainguard-dev/apko) assembles the image from apks alone, with no Dockerfile and no build steps inside the image.

1. `apk`, once per architecture on a runner of that architecture. melange installs the hash-pinned `requirements.txt` into a virtual environment on Wolfi's Python 3.13, copies the application beside it, and runs the package's own test: `--version` and an import of every compiled dependency. The recipe is `wolfi/omada-release-watch.yaml`.
2. `build`, once. apko resolves `wolfi/omada-release-watch.apko.yaml` into a lock file, builds both platforms from it, pushes the index to a registry inside the job, and copies it to GHCR by digest with a staging tag, `sha-<commit>`.
3. `scan`, once per platform:
   1. Generate an SBOM with Syft against that platform's image.
   2. Scan with Grype, applying `.grype-ignore.yaml`, and with Trivy. Both are reports only.
   3. On amd64 only, scan the source tree for secrets and misconfiguration with Trivy. This one stops the release, since it is about this repository rather than a CVE in a package.
   4. Attach the SBOM and both reports to that platform's image digest.
4. `publish`, once, after both platforms are scanned:
   1. Sign the manifest and every platform image with keyless Cosign.
   2. Attest each platform image with apko's SPDX SBOM, and the manifest with SLSA build provenance.
   3. Verify the signature.
   4. Claim the release number as a git tag.
   5. Promote the manifest digest to `v<VERSION>.<build>` and `latest`.
   6. Publish the GitHub Release with the reports and the lock file.

Step 3.4 and all of step 4 only run on a push to `main`. A `workflow_dispatch` run builds, scans, and stops.

The image holds Python, its shared libraries, CA certificates, time zone data and the application. It has no shell and no package manager, and runs as uid 100. A `-dev` variant with busybox can be built locally for debugging with `wolfi/build.sh load x86_64 dev`, and is never published.

Every scan, including the weekly re-scan, runs inside the `ghcr.io/jaturu/scanners:slim` image, which carries Syft, Trivy, Grype and their databases and is rebuilt nightly from its own repository. Each job pulls the floating tag once, logs the tool versions, and runs every scan in that job against the resolved digest through `scripts/scan.sh`, so nothing downloads a database at run time. The slim variant leaves out the Trivy Java database, which this image has no use for. Grype refuses a database older than five days, so if the nightly build stops, releases and the re-scan fail rather than scan against stale data.

---

# Why the pipeline is shaped this way

## Wolfi, melange and apko

Wolfi publishes fixes quickly and rebuilds its packages from source, so a fix upstream reaches the image on the next build rather than waiting on a distribution release. apko installs packages and nothing else: there is no `RUN`, so nothing in the image comes from a command whose output nobody recorded. The lock file names every package by checksum, which is what makes the image reproducible.

The Python dependencies are the exception to building from source. melange installs the wheels from PyPI that `requirements.txt` pins by hash, with `--only-binary`, so nothing is compiled during the build and every file is one whose hash was reviewed when the lockfile changed.

## Native runners instead of emulation

melange runs the package's test inside the build, so the apk for each architecture is built on a runner of that architecture rather than under QEMU. apko does no execution at all, so it assembles both platforms on one runner.

## Scanning per platform

The two platform images do not contain identical software: each holds its own architecture's build of every package. A single scan resolves a multi-platform manifest to the scanner's own architecture, so it covers one platform and silently ignores the other. Each platform is therefore scanned against its own manifest digest, and a gate failure on either one stops the release.

## Digest-scoped work before any release tag

Promotion and the release tags are the irreversible parts. Signing depends on external services that can fail for reasons unrelated to this repository, so signing and verification happen while only digests are in play. A signing failure therefore leaves no release tag behind.

Two caveats, because the surrounding steps are not digest-only. Scan reports are attached in the per-platform job, before signing. A staging tag, `sha-<commit>`, is written when the platform digests are merged, which is also before signing. Neither is a release tag, and neither carries a guarantee.

The git tag is claimed first, before any registry tag. It is what the build number is derived from, so claiming it up front means a later failure leaves a tag with no image, which is inert. Claiming it last instead lets a failure strand a published image with no tag, after which every retry recomputes the same number, hits the immutability check, and is refused. That blocks all further releases until someone creates the tag by hand.

The immutability check itself only treats a genuine not-found as "this tag is free". A rate limit, a 5xx, a DNS failure or an expired credential all stop the release rather than being read as an absent tag.

## Signing recursively, and attaching per platform

Automated consumers resolve an image reference to the platform-specific digest, because that is what they actually run. Signatures and attachments addressed only to the multi-platform manifest are invisible to them. `cosign sign --recursive` covers the manifest and every child, and the SBOMs and reports go on each platform image, so a policy engine that resolves `linux/arm64` finds them where it expects them.

## Attestations and ORAS attachments

The SPDX SBOM and the provenance are signed attestations, verified with `cosign verify-attestation` or `gh attestation verify`. Vulnerability scan results have no equally well-consumed attestation type, so the Grype and Trivy reports, and the CycloneDX SBOM they were run against, are published as ORAS referrers. The weekly re-scan reads that CycloneDX file.

## Waiting before verification

The registry does not serve a freshly written OCI referrer immediately. Verifying a signature in the same second it was created reports that no signature exists. The verify step waits, then retries until the signature resolves, bounded by a step timeout so a genuine failure still surfaces.

## Findings never block a release

A CVE with no fix would hold every release until upstream ships one, including releases that have nothing to do with it. So the scans only report. A High or Critical finding with a fix available is work someone can do, and the re-scan files a GitHub issue for it, labelled `vulnerability`. Everything else is listed on the status page. See [Is the current release safe to run today](#is-the-current-release-safe-to-run-today).

---

# Verifying a release by hand

## Find the digest

Always work from digests. Tags are mutable and can be moved. A digest and its signature are bound together.

```bash
crane digest ghcr.io/jaturu/omada-release-watch:latest
```

For the platform-specific digest, which is what attachments hang off:

```bash
crane digest --platform linux/amd64 ghcr.io/jaturu/omada-release-watch:latest
```

## Verify the signature

```bash
COSIGN_EXPERIMENTAL=1 cosign verify \
  --certificate-identity-regexp 'https://github.com/Jaturu/omada-release-watch/\.github/workflows/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/jaturu/omada-release-watch@sha256:<digest>
```

`COSIGN_EXPERIMENTAL=1` is required. Cosign 3 stores the signature as an OCI referrer, and without this variable `cosign verify` looks only for the older `sha256-<digest>.sig` tag and reports `no signatures found` on a correctly signed image.

There is no public key. Verification checks the signing certificate against the workflow identity and the GitHub OIDC issuer. Success confirms the image was signed by this repository's release workflow and that its digest is unchanged since signing. It says nothing about freshness.

The same command works against a platform digest.

## See what is attached

```bash
cosign tree ghcr.io/jaturu/omada-release-watch@sha256:<digest>
```

## Read the SBOM and scan reports

These attach to platform digests, so resolve the platform first.

```bash
oras discover ghcr.io/jaturu/omada-release-watch@sha256:<platform digest>
oras pull ghcr.io/jaturu/omada-release-watch@sha256:<platform digest> -o ./out
```

Each platform digest carries three files, named for the platform they describe:

| File | Contents |
|---|---|
| `sbom.cyclonedx.<platform>.json` | CycloneDX SBOM |
| `grype-report.<platform>.json` | Grype findings |
| `trivy-report.<platform>.json` | Trivy findings |

## Is the current release safe to run today

[`security-status.md`](security-status.md) answers that one, and it is the page to read if you are deciding whether to pull the image. The rescan workflow rewrites it weekly on Mondays, after every release, and on demand from the Actions tab. It opens with the counts per severity, each CVE counted once however many packages, platforms or scanners report it. A table then compares the image with `python:3.13-alpine`, `python:3.13-slim` and `cgr.dev/chainguard/python:latest`, scanned by Grype in the same run against the same database. Below that comes every finding against the current release, with the platforms it affects, and then the suppressions and whether a fix has appeared for any of them.

The README carries the comparison table, rewritten by the same run between two markers, and two badges. One reads `docs/security-status.json` for the counts. The other is the date that file was last committed, so a re-scan that stops running shows up as an old date.

It is regenerated rather than accumulated, so the file's git history is the record of when a finding appeared or went away.

The re-scan does not rebuild or pull the image. It reads the CycloneDX SBOM already attached to each published platform digest and runs Grype and Trivy against that, using the same `.grype-ignore.yaml` the release scans used. Scanning the SBOM covers the same targets as scanning the image, both the Wolfi packages and the Python packages.

The run never fails on a finding. For each High or Critical finding that has a fix version, it opens an issue titled with the CVE and package, unless one is already open, and closes issues whose finding a later re-scan no longer reports. A fixed Python package means raising its pin in `requirements.in`. A fixed Wolfi package only needs the next build, so any merge to main picks it up.

Everything under Releases is the opposite: a snapshot frozen at build time that never changes. Use those to answer what was known when a given version shipped, and this page to answer what is known now.

## Reading a release without registry tooling

The commands above are the authoritative path, because they read what is bound to the digest. For a quick look with nothing installed, each release also has a GitHub Release page:

```
https://github.com/Jaturu/omada-release-watch/releases/tag/v<VERSION>.<build>
```

The body renders the component counts and the scan results per platform, including anything suppressed by `.grype-ignore.yaml` and the reason recorded for it. The six report files are attached as assets, two platforms by SBOM, Grype and Trivy.

Neither this page nor the registry attachments are signed. `cosign sign --recursive` covers the manifest list and the platform images inside it. The ORAS attachments are separate manifests that name a platform image as their subject, and nothing signs them, so `oras discover` on an SBOM referrer returns no signature. The signature establishes that the image is the one this repository's workflow built. It says nothing about the SBOM or the scan reports beyond the fact that the same run produced them.

Findings are also a snapshot. They record what the scanners knew when the release was built, and the body states both the scan time and the vulnerability database date so that age is visible. An advisory published later against a package in an older release will not appear on that release's page.

## Read the attestations

The SBOM apko recorded for a platform image:

```bash
COSIGN_EXPERIMENTAL=1 cosign verify-attestation --type spdxjson \
  --certificate-identity-regexp 'https://github.com/Jaturu/omada-release-watch/\.github/workflows/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/jaturu/omada-release-watch@sha256:<platform digest> \
  | jq -r '.payload | @base64d | fromjson | .predicate.packages[].name'
```

The build provenance for the manifest:

```bash
gh attestation verify oci://ghcr.io/jaturu/omada-release-watch@sha256:<digest> \
  --repo Jaturu/omada-release-watch
```

## Verify the wheel

Download the wheel and its `.sigstore.json` bundle from the release, then check the signature:

```bash
cosign verify-blob \
  --bundle omada_release_watch-<VERSION>.<build>-py3-none-any.whl.sigstore.json \
  --certificate-identity-regexp 'https://github.com/Jaturu/omada-release-watch/\.github/workflows/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  omada_release_watch-<VERSION>.<build>-py3-none-any.whl
```

Or the provenance:

```bash
gh attestation verify omada_release_watch-<VERSION>.<build>-py3-none-any.whl --repo Jaturu/omada-release-watch
```

The build number is part of the version, so release `v1.0.0.26` carries `omada_release_watch-1.0.0.26-py3-none-any.whl`, and both the wheel and the image report `1.0.0.26` from `--version`. Releases up to `v1.0.0-25` used a dash before the build number.

## Reproducing the image

Each release carries `apko.lock.json`. Building `wolfi/omada-release-watch.apko.yaml` with that lock file, and the apk built from the same commit, gives the same files, byte for byte, with one exception: `/etc/apk/keys` holds the public half of the key that signed the apk, and every build makes its own key. Compare the file trees, or the layers with that one file left out.

## Reading the Grype reports

Grype runs with `.grype-ignore.yaml` applied, and splits its findings into two lists. `matches` holds the findings that count. `ignoredMatches` holds findings suppressed by a rule, each recording which rule suppressed it.

```bash
jq '.ignoredMatches' ./out/grype-report.linux-amd64.json
```

A CVE appearing there was reviewed and accepted, not overlooked. The rules carry no free-text justification, only matching criteria, so the reasoning lives in the comments in `.grype-ignore.yaml`.

Trivy scans independently without consulting the Grype ignore file, so the two reports will not always agree. The status page merges them by CVE.

---

# Verifying from automation

Automation should resolve to the platform digest and verify that, not the tag and not the manifest. This is why signing is recursive and attachments are per platform.

## The identity to trust

| Field | Value |
|---|---|
| Certificate identity | `https://github.com/Jaturu/omada-release-watch/.github/workflows/image.yml@refs/heads/main` |
| Identity regexp | `https://github.com/Jaturu/omada-release-watch/\.github/workflows/.*` |
| OIDC issuer | `https://token.actions.githubusercontent.com` |

The regexp form tolerates the workflow file being renamed. Pin the exact identity instead if you want a rename to break verification deliberately.

## In a CI step

```bash
DIGEST="$(crane digest --platform linux/amd64 ghcr.io/jaturu/omada-release-watch:latest)"

COSIGN_EXPERIMENTAL=1 cosign verify \
  --certificate-identity-regexp 'https://github.com/Jaturu/omada-release-watch/\.github/workflows/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "ghcr.io/jaturu/omada-release-watch@${DIGEST}"
```

A non-zero exit means do not deploy. `COSIGN_EXPERIMENTAL=1` must be set in the environment, not only in an interactive shell.

## In an admission controller

Sigstore's policy-controller and Kyverno both verify keyless signatures using the identity and issuer above. Two requirements specific to this image:

The registry is public, so the controller needs no pull credentials.

The controller must be able to read OCI referrers, since the signature is stored that way rather than as a `.sig` tag. Older versions that only understand the legacy tag scheme will report no signature on a correctly signed image. This is the same failure the `COSIGN_EXPERIMENTAL` variable works around for the cosign CLI.

## SBOM policy

For tools that evaluate signed SBOMs, such as policy-controller or Kyverno, use the SPDX attestation on the platform digest, with the identity above. For tools that consume CycloneDX directly, pull the attached file from the platform digest as shown above.

---

# Constraints worth knowing

Keyless signing writes to the public Rekor transparency log. Every release therefore has an independent public record of its digest, repository path and workflow identity, held somewhere this project does not control. That is worth more than it costs: a release cannot be quietly un-made, and a signature can be checked against a log nobody here can rewrite.

Release tags are immutable. The pipeline refuses to move an existing `v<VERSION>.<build>` tag rather than overwrite it, and only a genuine not-found counts as a free tag, so a rate limit or an outage stops the release instead of being mistaken for an absent tag. The build number comes from counting existing git tags, and the tag is claimed before anything is published.

Freshly written referrers are not served immediately. Anything verifying a signature or attachment moments after it was created should expect to wait and retry.
