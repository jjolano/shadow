# Shadow's build-lane matrix. The fields every project targeting a lane must
# agree on -- ARCHS, TARGET, SCHEME, DEPLOY, DEPLOY_ARM64E, ABI -- come from
# $THEOS/bin/lane.sh so Shadow and HookKit cannot drift apart. Only Shadow's own
# packaging identity and firmware limits are defined here.
#
# Sourced by build.sh and the scripts under .github/scripts and scripts/;
# build-lanes.mk reads the same fields via $(shell). Consumers must read these
# fields rather than duplicate package limits.

. "${THEOS:?THEOS must point to Theos}/bin/lane.sh"

shadow_lane_field() { # <lane> <field>
    # Shared fields are Theos's; only Shadow-specific ones are answered here.
    case "$2" in
    FLOOR|CEILING|PACKAGE|PACKAGE_ARCH) ;;
    *) theos_lane_field "$1" "$2"; return ;;
    esac
    case "$1:$2" in
    rootful-legacy:FLOOR)         echo "9.0" ;;
    rootful-legacy:CEILING)       echo "14.0" ;;
    rootful-legacy:PACKAGE)       echo "me.jjolano.shadow.legacy" ;;
    rootful-legacy:PACKAGE_ARCH)  echo "iphoneos-arm" ;;
    rootful-modern:FLOOR)         echo "14.0" ;;
    rootful-modern:CEILING)       echo "" ;;
    rootful-modern:PACKAGE)       echo "me.jjolano.shadow" ;;
    rootful-modern:PACKAGE_ARCH)  echo "iphoneos-arm" ;;
    rootless:FLOOR)               echo "15.0" ;;
    rootless:CEILING)             echo "" ;;
    rootless:PACKAGE)             echo "me.jjolano.shadow" ;;
    rootless:PACKAGE_ARCH)        echo "iphoneos-arm64" ;;
    roothide:FLOOR)               echo "15.0" ;;
    roothide:CEILING)             echo "18.0" ;;
    roothide:PACKAGE)             echo "me.jjolano.shadow" ;;
    roothide:PACKAGE_ARCH)        echo "iphoneos-arm64e" ;;
    *) echo "unknown lane '$1' or field '$2'" >&2; return 1 ;;
    esac
}

shadow_last_package() { # <source directory> -- deb of its last `make package`
    package=$(cat "$1/.theos/last_package") || return
    case "$package" in
    /*) printf '%s\n' "$package" ;;
    *) printf '%s/%s\n' "$1" "$package" ;;
    esac
}

# Prefer a local co-dev checkout under DEPS_SOURCE_ROOT so an unpushed pin
# resolves. A pinned SHA can be unreachable from any ref (rewritten history)
# and clone only fetches refs, so fall back to fetching the commit itself.
shadow_clone_pin() { # <owner/repo> <sha> <directory>
    if [ -d "${DEPS_SOURCE_ROOT:-}/${1##*/}/.git" ]; then
        git clone --quiet "${DEPS_SOURCE_ROOT:-}/${1##*/}" "$3"
    else
        git clone --quiet "https://github.com/$1" "$3"
    fi || return
    git -C "$3" checkout --quiet --detach "$2" 2>/dev/null || {
        git -C "$3" fetch --quiet origin "$2" &&
        git -C "$3" checkout --quiet --detach FETCH_HEAD
    }
}
