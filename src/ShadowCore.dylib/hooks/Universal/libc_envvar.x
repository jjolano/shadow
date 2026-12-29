#import "UniversalHooks.h"
#import "../../policy/EnvironmentPolicy.h"

#import <stdlib.h>
#import <string.h>

// getenv: hidden names answer NULL and PATH is sanitized — shared policy
// (policy/EnvironmentPolicy.m) so the getenv, *environ and NSProcessInfo
// channels agree.
char* (*original_getenv)(const char* name);
char* replaced_getenv(const char* name) {
    if(!isCallerExternal()) {
        return original_getenv(name);
    }

    char* result = original_getenv(name);

    if(!result || !name || !name[0]) {
        return result;
    }

    // Stock iOS never has these set; their presence is the jailbreak signal
    // a detector reads back from getenv.
    if(shdw_env_name_hidden(name)) {
        return NULL;
    }

    if(strcmp(name, "PATH") == 0) {
        return shdw_env_sanitized_path(result);
    }

    return result;
}

static int (*original_setenv)(const char *name, const char *value,
                              int overwrite);
static int replaced_setenv(const char *name, const char *value, int overwrite) {
    shdw_env_path_cache_invalidate();
    int result = original_setenv(name, value, overwrite);
    shdw_env_publish_filtered();
    return result;
}

static int (*original_unsetenv)(const char *name);
static int replaced_unsetenv(const char *name) {
    shdw_env_path_cache_invalidate();
    int result = original_unsetenv(name);
    shdw_env_publish_filtered();
    return result;
}

static int (*original_putenv)(char *string);
static int replaced_putenv(char *string) {
    shdw_env_path_cache_invalidate();
    int result = original_putenv(string);
    shdw_env_publish_filtered();
    return result;
}

void shdw_universal_envvars_c(SHDWHookSession* hooks) {
    shdw_libc_install_group(hooks, SHADW_HOOK_GROUP_ENVVAR);
    // Keep the PATH sanitization cache coherent with the live environment and
    // the published `environ` view coherent with setenv/putenv mutations.
    [hooks hookFunction:setenv
        withReplacement:replaced_setenv
              outOldPtr:(void **)&original_setenv];
    [hooks hookFunction:unsetenv
        withReplacement:replaced_unsetenv
              outOldPtr:(void **)&original_unsetenv];
    [hooks hookFunction:putenv
        withReplacement:replaced_putenv
              outOldPtr:(void **)&original_putenv];
}

void* shdw_sym_policy_lookup_libc_envvar(const char* name) {
    if(!name) return NULL;
    if(original_setenv && strcmp(name, "setenv") == 0)
        return (void*)replaced_setenv;
    if(original_unsetenv && strcmp(name, "unsetenv") == 0)
        return (void*)replaced_unsetenv;
    if(original_putenv && strcmp(name, "putenv") == 0)
        return (void*)replaced_putenv;
    return NULL;
}
