# Shell view of build-support/hookkit.mk for the scripts that need a lane's
# HookKit directory. Requires THEOS.

shadow_hookkit_dir() { # <repo root> <lane>
    printf 'include %s\nshdw_print:\n\t@echo $(SHADOW_HOOKKIT_DIR)\n' "$1/build-support/hookkit.mk" |
        make -f - THEOS="$THEOS" SHADOW_LANE="$2" shdw_print
}
