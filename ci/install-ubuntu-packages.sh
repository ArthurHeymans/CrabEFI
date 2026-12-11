#!/usr/bin/env bash
# Hosted runners also configure third-party feeds. A failure there must not
# prevent installation of packages from the Ubuntu archive.
set -euo pipefail

sources=/etc/apt/sources.list.d/ubuntu.sources
if [[ ! -s $sources ]]; then
    echo "Missing Ubuntu archive configuration: $sources" >&2
    exit 1
fi
apt=(sudo apt-get -o "Dir::Etc::sourcelist=$sources" -o Dir::Etc::sourceparts=-)
"${apt[@]}" update
"${apt[@]}" install -y "$@"
