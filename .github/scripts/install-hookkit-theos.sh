#!/usr/bin/env bash
# Provision the pinned HookKit into $THEOS for one Shadow lane. HookKit is
# consumed from the Theos install (see build-support/hookkit.mk), not vendored, so CI runs
# this before build-deps.sh/build.sh. Local developers manage their own Theos
# HookKit (HookKit repo: make install-theos) and do not need this.
set -euo pipefail

LANE=${1:?usage: install-hookkit-theos.sh <rootful-legacy|rootful-modern|rootless|roothide>}
: "${THEOS:?THEOS must be set}"
: "${HOOKKIT:?HOOKKIT pin must be set}"
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/build-support/lanes.sh"

WORK=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/hookkit-theos.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

shadow_clone_pin jjolano/HookKit "$HOOKKIT" "$WORK/hookkit"

# Build and stage just this lane's framework into $THEOS at the location
# build-support/hookkit.mk resolves. install-theos.sh owns the lane -> path layout.
bash "$WORK/hookkit/tools/release/install-theos.sh" "$LANE"
echo "provisioned HookKit ($HOOKKIT) for $LANE into $THEOS"
