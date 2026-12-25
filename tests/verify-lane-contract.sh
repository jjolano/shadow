#!/bin/sh
# Keep build lanes and package control templates aligned.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/build-support/lanes.sh"

status=0

fail() {
    echo "LANE CONTRACT: $*" >&2
    status=1
}

require_firmware() { # <name> <Depends value> <floor> <ceiling or empty>
    case "$2" in
        *"firmware (>= $3)"*) ;;
        *) fail "$1 lacks firmware >= $3" ;;
    esac
    [ -z "$4" ] || case "$2" in
        *"firmware (<< $4)"*) ;;
        *) fail "$1 lacks firmware << $4" ;;
    esac
}

# Both bundle version keys must agree; the controls render one of them.
versions=$(grep -A1 -E '<key>CFBundle(ShortVersionString|Version)</key>' \
    src/ShadowSettings.bundle/Resources/Info.plist | sed -n 's|.*<string>\(.*\)</string>.*|\1|p' | sort -u)
[ "$(printf '%s\n' "$versions" | wc -l)" -eq 1 ] || fail "Info.plist bundle versions disagree"

# The pinned dependency controls repeat the legacy lane's firmware window.
for control in .github/controls/*-legacy; do
    require_firmware "$control" "$(sed -n 's/^Depends: //p' "$control")" \
        "$(shadow_lane_field rootful-legacy FLOOR)" "$(shadow_lane_field rootful-legacy CEILING)"
done

for lane in rootful-legacy rootful-modern rootless roothide; do
    template="$ROOT/packaging/controls/control.$lane.in"
    [ -f "$template" ] || { fail "$lane has no control template"; continue; }

    package=$(shadow_lane_field "$lane" PACKAGE)
    package_arch=$(shadow_lane_field "$lane" PACKAGE_ARCH)
    floor=$(shadow_lane_field "$lane" FLOOR)
    ceiling=$(shadow_lane_field "$lane" CEILING)
    target=$(shadow_lane_field "$lane" TARGET)
    sdk=${target#iphone:clang:}
    sdk=${sdk%%:*}
    rendered=$("$ROOT/scripts/gen-control.sh" "$lane") || { fail "$lane control template failed to render"; continue; }
    deps=$(printf '%s\n' "$rendered" | sed -n 's/^Depends: //p')
    actual_package=$(printf '%s\n' "$rendered" | sed -n 's/^Package: //p')
    actual_arch=$(printf '%s\n' "$rendered" | sed -n 's/^Architecture: //p')

    [ -n "$sdk" ] && [ "$sdk" != "$target" ] || fail "$lane has no SDK in TARGET '$target'"
    [ "$actual_package" = "$package" ] || fail "$lane package '$actual_package' != '$package'"
    [ "$actual_arch" = "$package_arch" ] || fail "$lane architecture '$actual_arch' != '$package_arch'"
    printf '%s\n' "$rendered" | grep -qx "Version: $versions" || fail "$lane version is not '$versions'"

    require_firmware "$lane" "$deps" "$floor" "$ceiling"
done

[ "$status" -eq 0 ] || exit "$status"
echo "OK: build lanes and package metadata agree"
