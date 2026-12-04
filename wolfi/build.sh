#!/usr/bin/env bash
# Builds the image on Wolfi: a melange apk per architecture, then one apko image.
# Usage, from the repository root:
#   wolfi/build.sh apk <x86_64|aarch64>        apk and a throwaway key in wolfi/out
#   wolfi/build.sh publish <arch,...> <repo>   lock file, SBOMs, pushed to <repo>, digest in wolfi/out
#   wolfi/build.sh load [arch] [dev]           both, then loads omada-release-watch[-dev]:local
set -euo pipefail

MELANGE=cgr.dev/chainguard/melange@sha256:5bfe28fbe3770bdf4c9a953f670f6afa08fbb07f1597a70c255b765e97a60299
APKO=cgr.dev/chainguard/apko@sha256:627d5cb31ef831748e2ae3528a0d7760276f823a6efc4f31b3a4cb87223fee73
OUT=wolfi/out
VERSION="$(tr -d '[:space:]' < VERSION)"

melange() { docker run --rm --privileged -v "$PWD/$OUT":/work -w /work "$MELANGE" "$@"; }
apko() { docker run --rm --network host -v "$PWD/$OUT":/work -w /work "$APKO" "$@"; }

# Only what the package needs, so local clutter never reaches the build.
stage_source() {
    rm -rf "$OUT/src" && mkdir -p "$OUT/src"
    cp -r omada_release_watch omada-release-watch.py config.example.yaml VERSION \
        requirements.txt LICENSE NOTICE COPYRIGHT "$OUT/src/"
}

apk() {
    local arch="$1"
    mkdir -p "$OUT/packages"
    stage_source
    [ -f "$OUT/melange-$arch.rsa" ] || melange keygen "melange-$arch.rsa"
    sed "s#^  version: .*#  version: \"$VERSION\"#" wolfi/omada-release-watch.yaml > "$OUT/omada-release-watch.yaml"
    melange build omada-release-watch.yaml --arch "$arch" --source-dir src \
        --signing-key "melange-$arch.rsa" --out-dir packages
}

# omada-release-watch.apko.yaml, or the -dev one with busybox.
config() {
    local name="$1" extra="" keys
    [ "$name" = omada-release-watch ] || extra="    - busybox"
    keys="$(cd "$OUT" && printf '    - /work/%s\n' melange-*.rsa.pub)"
    awk -v keys="$keys" -v extra="$extra" -v version="$VERSION" \
        -v revision="$(git rev-parse HEAD 2>/dev/null || echo unknown)" \
        '/@KEYS@/ { print keys; next }
         /@DEV@/ { if (extra != "") print extra; next }
         { gsub(/@VERSION@/, version); gsub(/@REVISION@/, revision); print }' \
        wolfi/omada-release-watch.apko.yaml > "$OUT/$name.apko.yaml"
}

# Lock, then build to an OCI archive, or with a registry prefix publish there
# and write <name>.digest. The lock file and SBOMs land in wolfi/out either way.
image() {
    local archs="$1" prefix="$2" name="$3"
    config "$name"
    mkdir -p "$OUT/sbom-$name"
    apko lock "$name.apko.yaml" --arch "$archs" --output "$name.lock.json"
    if [ -z "$prefix" ]; then
        apko build --lockfile "$name.lock.json" --arch "$archs" --sbom-path "sbom-$name" \
            "$name.apko.yaml" "$name:local" "$name.tar"
    else
        # stdout is the index reference, the per-arch images come first.
        apko publish --lockfile "$name.lock.json" --arch "$archs" --sbom-path "sbom-$name" \
            "$name.apko.yaml" "$prefix:$name" | sed -n 's/.*@//p' | tail -n1 > "$OUT/$name.digest"
        [ -s "$OUT/$name.digest" ] || { echo "build.sh: no index digest for $name" >&2; exit 1; }
    fi
}

case "${1:-}" in
    apk) apk "${2:?arch}" ;;
    publish) image "${2:?arch list}" "${3:?registry prefix}" omada-release-watch ;;
    load)
        arch="${2:-x86_64}"
        name=omada-release-watch${3:+-dev}
        apk "$arch"
        image "$arch" "" "$name"
        docker load -q -i "$OUT/$name.tar" ;;
    *) sed -n '2,6p' "$0" >&2; exit 2 ;;
esac
