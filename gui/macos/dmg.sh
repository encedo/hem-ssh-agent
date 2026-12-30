#!/bin/sh
# The usual disk image, the app beside a link to Applications:
#   dmg.sh "<HEM SSH agent.app>" <out.dmg>
# Used by build.sh, and by release.yml again around the signed app.
set -eu
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
ditto "$1" "$work/HEM SSH agent.app"
ln -s /Applications "$work/Applications"
hdiutil create -quiet -ov -volname "HEM SSH agent" -srcfolder "$work" -format UDZO "$2"
