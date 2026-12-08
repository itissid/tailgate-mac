#!/bin/sh
# Artist-side tool, not a build dependency. The signed UI uses the reviewed .icns.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
art="$root/Release/Artwork"
work=$(mktemp -d "${TMPDIR:-/tmp}/TailgateIcon.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
setdir="$work/Tailgate.iconset"
mkdir "$setdir"
for points in 16 32 128 256 512; do
    for scale in 1 2; do
        suffix=''; [ "$scale" = 1 ] || suffix='@2x'
        pixels=$((points * scale))
        rsvg-convert -w "$pixels" -h "$pixels" -o "$setdir/icon_${points}x${points}${suffix}.png" "$art/Tailgate.svg"
    done
done
/usr/bin/iconutil -c icns "$setdir" -o "$work/Tailgate.icns"
cp "$work/Tailgate.icns" "$art/Tailgate.icns"
