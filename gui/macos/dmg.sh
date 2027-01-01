#!/bin/sh
# The disk image: a window that says to drag the app onto the link to
# Applications beside it.
#   dmg.sh "<HEM SSH agent.app>" <out.dmg>
# Used by build.sh, and by release.yml again around the signed app. The
# window's layout is a file made once by dmg-layout.py: no Finder is needed here.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
ditto "$1" "$work/HEM SSH agent.app"
ln -s /Applications "$work/Applications"
cp "$here/dmg-background.tiff" "$work/.background.tiff"
cp "$here/dmg-layout.DS_Store" "$work/.DS_Store"
hdiutil create -quiet -ov -volname "HEM SSH agent" -srcfolder "$work" -fs HFS+ -format UDZO "$2"
