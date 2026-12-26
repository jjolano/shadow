// Process policy. The kinfo cache, the filtered KERN_PROC list enumeration
// and the libproc pid cache came from the near-identical copies in
// hooks/libc.x and hooks/syscall.x; the raw surface additionally
// re-entrancy-guards its original calls (kept behind the `reentrant`
// parameter so the per-surface semantics are unchanged).

#import "ProcessPolicy.h"
#import "EnvironmentPolicy.h"

#import "../HookRuntime.h"

#import <ctype.h>
#import <pthread.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/event.h>
#import <sys/sysctl.h>
#import <time.h>
#import <unistd.h>

static shdw_sysctl_proc_fn shdw_policy_original_sysctl;

void shdw_process_policy_set_sysctl(shdw_sysctl_proc_fn sysctl) {
  shdw_policy_original_sysctl = sysctl;
}

int shdw_sysctl_mib_policy(shdw_sysctl_proc_fn orig, int *name, u_int namelen,
                           void *oldp, size_t *oldlenp, void *newp,
                           size_t newlen) {
  if (name == NULL || namelen == 0) {
    return orig(name, namelen, oldp, oldlenp, newp, newlen);
  }

  shdw_proc_mib_kind_t kind = shdw_proc_mib_kind(name, namelen);

  // kern.bootargs: answered directly (empty string, stock semantics) —
  // see shdw_bootargs_filtered. Setting boot args (newp) passes through.
  if (kind == SHADW_PROC_MIB_BOOTARGS && newp == NULL) {
    return shdw_bootargs_filtered(oldp, oldlenp);
  }

  // Per-pid query of a filtered daemon answers the stock dead shape
  // (rc=0, *oldlenp=0): stock never errors here.
  if (kind == SHADW_PROC_MIB_PID_OTHER) {
    if (shdw_pid_is_restricted(name[3])) {
      if (!oldlenp) {
        errno = EFAULT;
        return -1;
      }
      *oldlenp = 0;
      return 0;
    }
  } else if (kind == SHADW_PROC_MIB_ARGS2_OTHER ||
             kind == SHADW_PROC_MIB_ARGS_OTHER) {
    if (shdw_pid_is_restricted(name[2])) {
      errno = (kind == SHADW_PROC_MIB_ARGS2_OTHER) ? EINVAL : ENOENT;
      return -1;
    }
  }

  int ret;

  if (kind == SHADW_PROC_MIB_LIST && newp == NULL && oldlenp != NULL) {
    // Filtered KERN_PROC list enumeration: restricted processes removed,
    // self trace flags cleared, stock size semantics preserved, and the
    // caller's selector arguments honoured (the filter snapshots and uses
    // the supplied MIB for every original call). The libc/export original
    // calls cannot re-enter the raw-syscall dispatch, so no in-progress
    // guard (reentrant = NO).
    ret = shdw_proc_list_filtered(orig, name, namelen, oldp, oldlenp, NO);
  } else {
    ret = orig(name, namelen, oldp, oldlenp, newp, newlen);
  }

  // Remove trace flags from our own process record — only on valid success
  // and only when the caller's buffer actually carries the record.
  if (ret == 0 && kind == SHADW_PROC_MIB_PID_SELF && oldp && oldlenp &&
      *oldlenp >= sizeof(struct kinfo_proc)) {
    shdw_proc_sanitize_self_record((struct kinfo_proc *)oldp);
  }

  // Own KERN_PROCARGS(2): the kernel payload is the raw launch argv/envp;
  // rebuild it to agree with the filtered NSProcessInfo/getenv views.
  if (ret == 0 &&
      (kind == SHADW_PROC_MIB_ARGS2_SELF ||
       kind == SHADW_PROC_MIB_ARGS_SELF) &&
      oldp && oldlenp && *oldlenp > (size_t)sizeof(int)) {
    shdw_procargs2_filter(oldp, oldlenp);
  }

  return ret;
}

// libproc.h isn't shipped in the theos SDK; declare the symbols we need
// (all stable libSystem exports).
extern int proc_pidpath(int pid, void *buffer, uint32_t buffersize);

// Short process names (kp_proc.p_comm, MAXCOMLEN=16, so truncated) that
// belong to jailbreak/reverse-engineering daemons. A sandboxed app cannot
// proc_pidpath() a root daemon (EPERM) — the path classifier then fails open
// and leaves the process in the enumeration, where a detector reads p_comm
// and matches "sshd"/"Cydia"/etc. The kinfo record already carries p_comm in
// hand during filtering, so classify on it directly. Names are matched
// case-insensitively as substrings against the (possibly 15-char-truncated)
// comm. Stock-daemon collisions are avoided by using jailbreak-specific
// tokens only. Single source: the same table backs the executable-path
// substring check below (unified — the old pid-path checks matched only
// sshd/frida/dropbear while kinfo matched the full list).
static const char *const kRestrictedComm[] = {
    "sshd",       "dropbear",      "frida",       "cynject",   "cycript",
    "cydia",      "sileo",         "zebra",       "substrate", "substrated",
    "jailbreakd", "amfid_payload", "launchdhook", "ellekit",   "jbctl",
    "substitute", "libhooker",     "palera1n",    "roothide",  "varclean",
};
static const size_t kRestrictedCommCount =
    sizeof(kRestrictedComm) / sizeof(kRestrictedComm[0]);

static BOOL shdw_comm_is_restricted(const char *comm) {
  if (!comm || !comm[0])
    return NO;
  char lower[17];
  size_t n = 0;
  for (; comm[n] && n < sizeof(lower) - 1; n++) {
    lower[n] = (char)tolower((unsigned char)comm[n]);
  }
  lower[n] = '\0';
  for (size_t i = 0; i < kRestrictedCommCount; i++) {
    if (strstr(lower, kRestrictedComm[i]))
      return YES;
  }
  return NO;
}

// Executable-path substring check sharing kRestrictedComm (single source).
// Lowercase path expected. "frida" already covers "frida-server", so no
// separate token. Conservative by design: every token is jailbreak-specific
// (no stock iOS path contains these), so widening the pid-path checks from
// 3 tokens to the full table adds no stock false-positive surface.
static BOOL shdw_path_has_restricted_token(NSString *lower) {
  if (!lower || [lower length] == 0)
    return NO;
  for (size_t i = 0; i < kRestrictedCommCount; i++) {
    if ([lower containsString:@(kRestrictedComm[i])])
      return YES;
  }
  return NO;
}

// Shared executable-path classification for the sysctl and libproc channels.
// Sets *out_available to whether proc_pidpath answered at all (callers that
// have a kinfo fallback need to distinguish EPERM from a benign path).
static BOOL shdw_classify_pid_path(pid_t pid, BOOL *out_available) {
  char path[PATH_MAX];
  BOOL available = proc_pidpath(pid, path, sizeof(path)) > 0;
  if (out_available)
    *out_available = available;
  if (!available)
    return NO;

  NSString *lower = [@(path) lowercaseString];
  if (shdw_path_has_restricted_token(lower))
    return YES;
  return [_shadow isCPathRestricted:path];
}

// --- kinfo_proc classification cache (pid + process start time) -----------

// One TTL for both classification caches below: a stale verdict window the
// detector can measure must be identical across the sysctl and libproc
// channels, or the window difference itself is a cross-API contradiction.
// Keyed pid+starttime (kinfo) vs pid-only (libproc) as before; only the
// duration is shared.
#define SHADW_PROC_CACHE_SIZE 32
#define SHADW_PROC_CACHE_TTL 2 // seconds

typedef struct {
  pid_t pid;
  time_t start_sec; // kp_proc.p_starttime
  suseconds_t start_usec;
  time_t stamp; // time(NULL) at fill
  BOOL restricted;
} shdw_proc_cache_entry_t;

static shdw_proc_cache_entry_t shdw_proc_cache[SHADW_PROC_CACHE_SIZE];
static NSUInteger shdw_proc_cache_next = 0;
static pthread_mutex_t shdw_proc_cache_lock = PTHREAD_MUTEX_INITIALIZER;

BOOL shdw_proc_is_restricted(const struct kinfo_proc *p) {
  pid_t pid = p->kp_proc.p_pid;
  time_t start_sec = p->kp_proc.p_starttime.tv_sec;
  suseconds_t start_usec = p->kp_proc.p_starttime.tv_usec;
  time_t now = time(NULL);

  pthread_mutex_lock(&shdw_proc_cache_lock);

  for (NSUInteger i = 0; i < SHADW_PROC_CACHE_SIZE; i++) {
    const shdw_proc_cache_entry_t *e = &shdw_proc_cache[i];

    if (e->pid == pid && e->start_sec == start_sec &&
        e->start_usec == start_usec && now - e->stamp < SHADW_PROC_CACHE_TTL) {
      BOOL verdict = e->restricted;
      pthread_mutex_unlock(&shdw_proc_cache_lock);
      return verdict;
    }
  }

  pthread_mutex_unlock(&shdw_proc_cache_lock);

  // p_comm is authoritative even when proc_pidpath EPERMs on a root daemon.
  BOOL restricted = shdw_comm_is_restricted(p->kp_proc.p_comm)
                        ? YES
                        : shdw_classify_pid_path(pid, NULL);

  pthread_mutex_lock(&shdw_proc_cache_lock);

  NSUInteger slot = shdw_proc_cache_next;
  shdw_proc_cache_next = (shdw_proc_cache_next + 1) % SHADW_PROC_CACHE_SIZE;

  shdw_proc_cache[slot].pid = pid;
  shdw_proc_cache[slot].start_sec = start_sec;
  shdw_proc_cache[slot].start_usec = start_usec;
  shdw_proc_cache[slot].stamp = now;
  shdw_proc_cache[slot].restricted = restricted;

  pthread_mutex_unlock(&shdw_proc_cache_lock);
  return restricted;
}

BOOL shdw_pid_restricted_uncached(pid_t pid) {
  if (pid <= 0) {
    return NO;
  }

  return shdw_classify_pid_path(pid, NULL);
}

// --- libproc pid classification cache (pid only) ---------------------------
// Classification is pid-only (libproc hands us no start time), so the cache
// keys on pid alone with a short 2s TTL — a reused pid can inherit a stale
// verdict for at most 2s, and a miss just re-classifies, so results stay
// identical. Residual timing side-channel: a detector watching enumeration
// latency/timing across the TTL boundary can infer cache hits, but verdicts
// stay identical so nothing is exposed beyond timing. Same fail-open rule
// as the sysctl path: an unclassifiable process (proc_pidpath EPERM) is
// kept — denying legitimate processes would corrupt process counts on stock
// devices. The lock is never held across classification (isCPathRestricted
// is an ObjC call that could re-enter hooked code).

#define SHADW_PID_CACHE_SIZE 32
// Same SHADW_PROC_CACHE_TTL as the kinfo cache above (shared duration).

typedef struct {
  pid_t pid;
  time_t stamp;
  BOOL restricted;
} shdw_pid_cache_entry_t;

static shdw_pid_cache_entry_t shdw_pid_cache[SHADW_PID_CACHE_SIZE];
static NSUInteger shdw_pid_cache_next = 0;
static pthread_mutex_t shdw_pid_cache_lock = PTHREAD_MUTEX_INITIALIZER;

BOOL shdw_pid_is_restricted(pid_t pid) {
  // Own pid is never restricted: the process's own list entry, pidpath and
  // pidinfo stay visible, matching the sysctl filter (which sanitizes the
  // self record instead of dropping it).
  if (pid == getpid()) {
    return NO;
  }

  time_t now = time(NULL);

  pthread_mutex_lock(&shdw_pid_cache_lock);

  for (NSUInteger i = 0; i < SHADW_PID_CACHE_SIZE; i++) {
    const shdw_pid_cache_entry_t *e = &shdw_pid_cache[i];

    if (e->pid == pid && now - e->stamp < SHADW_PROC_CACHE_TTL) {
      BOOL verdict = e->restricted;
      pthread_mutex_unlock(&shdw_pid_cache_lock);
      return verdict;
    }
  }

  pthread_mutex_unlock(&shdw_pid_cache_lock);

  BOOL available = NO;
  BOOL restricted = shdw_classify_pid_path(pid, &available);

  if (!available && shdw_policy_original_sysctl) {
    // Sandbox EPERM on a root daemon leaves no path to judge: fetch the
    // kinfo record through the ORIGINAL sysctl (bypasses the hook, so no
    // re-entry) and classify with the SAME kinfo predicate the sysctl
    // filter uses, so both channels drop identical sets and their counts
    // agree. Fail open when the record is unavailable.
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    struct kinfo_proc kp;
    size_t len = sizeof(kp);
    memset(&kp, 0, sizeof(kp));
    if (shdw_policy_original_sysctl(mib, 4, &kp, &len, NULL, 0) == 0 &&
        len >= sizeof(kp) && kp.kp_proc.p_pid == pid) {
      restricted = shdw_proc_is_restricted(&kp);
    }
  }

  pthread_mutex_lock(&shdw_pid_cache_lock);

  NSUInteger slot = shdw_pid_cache_next;
  shdw_pid_cache_next = (shdw_pid_cache_next + 1) % SHADW_PID_CACHE_SIZE;

  shdw_pid_cache[slot].pid = pid;
  shdw_pid_cache[slot].stamp = now;
  shdw_pid_cache[slot].restricted = restricted;

  pthread_mutex_unlock(&shdw_pid_cache_lock);
  return restricted;
}

int shdw_proc_pids_filtered(pid_t *pids, int count) {
  int out = 0;

  for (int i = 0; i < count; i++) {
    if (shdw_pid_is_restricted(pids[i])) {
      continue;
    }

    if (out != i) {
      pids[out] = pids[i];
    }

    out++;
  }

  return out;
}

// --- filtered KERN_PROC list enumeration -----------------------------------

static _Thread_local BOOL shdw_proc_list_in_progress_flag = NO;

BOOL shdw_proc_list_in_progress(void) {
  return shdw_proc_list_in_progress_flag;
}

static void shdw_proc_list_reentrant_cleanup(BOOL *active) {
  if (*active)
    shdw_proc_list_in_progress_flag = NO;
}

int shdw_proc_list_filtered(shdw_sysctl_proc_fn orig, int *mib, u_int miblen,
                            void *oldp, size_t *oldlenp, BOOL reentrant) {
  // Caller-owned MIB: snapshot it once so every original call (size probe,
  // fetch, churn retry) sees the identical selector, even if the caller
  // mutates the array from another thread mid-filter. Callers and the
  // classifier only route 3- or 4-element lists; the copy is bounded
  // regardless, for memory safety.
  int snapshot[4];
  u_int n = miblen < 4 ? miblen : 4;

  memcpy(snapshot, mib, (size_t)n * sizeof(int));

  BOOL reentrant_scope
      __attribute__((cleanup(shdw_proc_list_reentrant_cleanup))) = reentrant;
  if (reentrant_scope) {
    shdw_proc_list_in_progress_flag = YES;
  }

  // Size-only query: hand the kernel's own estimate back UNCHANGED. Stock
  // KERN_PROC size-only answers the whole-table size plus KERN_PROCSLOP
  // regardless of selector, so rewriting it to the exact filtered size is
  // itself a filtered-list fingerprint. One direct call, no full fetch.
  if (oldp == NULL) {
    int ret = orig(snapshot, n, NULL, oldlenp, NULL, 0);
    return ret;
  }

  size_t capacity = 0;
  int ret = orig(snapshot, n, NULL, &capacity, NULL, 0);

  if (ret != 0) {
    return ret; // kernel owns the error and *oldlenp
  }

  // Slack for process churn between the size and full queries.
  capacity += sizeof(struct kinfo_proc) * 8;

  struct kinfo_proc *procs = malloc(capacity);

  if (!procs) {
    errno = ENOMEM;
    return -1;
  }

  size_t actual = capacity;
  ret = orig(snapshot, n, procs, &actual, NULL, 0);

  if (ret != 0 && errno == ENOMEM) {
    // Churn outgrew the first buffer. A full KERN_PROC fetch reports the
    // bytes copied in *oldlenp on ENOMEM, not the required capacity, so
    // re-probe the size through the same MIB instead of reusing it.
    free(procs);

    capacity = 0;
    ret = orig(snapshot, n, NULL, &capacity, NULL, 0);

    if (ret != 0) {
      return ret; // kernel owns the error and *oldlenp
    }

    capacity += sizeof(struct kinfo_proc) * 8;
    procs = malloc(capacity);

    if (!procs) {
      errno = ENOMEM;
      return -1;
    }

    actual = capacity;
    ret = orig(snapshot, n, procs, &actual, NULL, 0);
  }

  if (ret != 0) {
    free(procs);
    return ret;
  }

  int count = (int)(actual / sizeof(struct kinfo_proc));
  int out = 0;

  for (int i = 0; i < count; i++) {
    struct kinfo_proc *p = &procs[i];

    if (p->kp_proc.p_pid == getpid()) {
      // Never report our own trace flags; and cross-API consistency:
      // getppid() reports parent 1, so the own record must say the
      // same (see the per-pid hooks).
      shdw_proc_sanitize_self_record(p);
    } else if (shdw_proc_is_restricted(p)) {
      continue;
    }

    if (out != i) {
      procs[out] = procs[i];
    }

    out++;
  }

  size_t needed = (size_t)out * sizeof(struct kinfo_proc);

  // Capacity in whole records: copy the largest whole-record filtered
  // prefix that fits and never a partial record (see the header contract).
  size_t fit =
      (*oldlenp / sizeof(struct kinfo_proc)) * sizeof(struct kinfo_proc);

  if (fit > needed) {
    fit = needed;
  }

  if (fit != 0) {
    memcpy(oldp, procs, fit);
  }

  free(procs);

  if (fit < needed) {
    // Short buffer: measured target ABI — the fitting prefix above is
    // copied, then ENOMEM with *oldlenp = 0.
    *oldlenp = 0;
    errno = ENOMEM;
    return -1;
  }

  *oldlenp = needed;
  return 0;
}

BOOL shdw_kevent_proc_restricted(const struct kevent *changelist, int count,
                                 pid_t self) {
  for (int i = 0; i < count; i++) {
    if (changelist[i].filter == EVFILT_PROC) {
      pid_t pid = (pid_t)changelist[i].ident;

      if (pid > 0 && pid != self && shdw_pid_is_restricted(pid)) {
        return YES;
      }
    }
  }

  return NO;
}

BOOL shdw_kevent64_proc_restricted(const struct kevent64_s *changelist,
                                   int count, pid_t self) {
  for (int i = 0; i < count; i++) {
    if (changelist[i].filter == EVFILT_PROC) {
      pid_t pid = (pid_t)changelist[i].ident;

      if (pid > 0 && pid != self && shdw_pid_is_restricted(pid)) {
        return YES;
      }
    }
  }

  return NO;
}

// --- self-record sanitization ----------------------------------------------

void shdw_proc_sanitize_self_record(struct kinfo_proc *p) {
  // CS_DEBUGGED-adjacent kernel state: never report our own trace flags.
  p->kp_proc.p_flag &= ~P_TRACED;
  p->kp_proc.p_flag &= ~P_SELECT;
  p->kp_eproc.e_ppid = 1;
}

// --- sysctl MIB classification ---------------------------------------------

// The real {CTL_KERN, KERN_BOOTARGS} MIB, resolved once via
// sysctlnametomib (see shdw_proc_mib_kind). mib[0] stays 0 until resolved.
static int shdw_bootargs_mib[2] = {0, 0};
static BOOL shdw_bootargs_mib_resolved = NO;

shdw_proc_mib_kind_t shdw_proc_mib_kind(const int *name, u_int namelen) {
  if (!name || namelen == 0) {
    return SHADW_PROC_MIB_NONE;
  }

  if (name[0] != CTL_KERN) {
    return SHADW_PROC_MIB_NONE;
  }

  // KERN_BOOTARGS is a direct CTL_KERN child — but its MIB number is NOT
  // stable across xnu builds (the theos SDK ships no constant, and a
  // hardcoded guess answers ENOENT from the kernel on xnu-8020). Resolve
  // the real MIB once via sysctlnametomib and classify by value. Failure
  // to resolve classifies NONE (fail-open: pass-through untouched).
  if (!shdw_bootargs_mib_resolved) {
    int resolved[2] = {0, 0};
    size_t miblen = sizeof(resolved) / sizeof(resolved[0]);
    if (sysctlnametomib("kern.bootargs", resolved, &miblen) == 0 &&
        miblen == 2) {
      shdw_bootargs_mib[0] = resolved[0];
      shdw_bootargs_mib[1] = resolved[1];
    }
    // One-shot: the kernel name table is static, so a failed lookup is
    // permanent and must not add sysctl work to every later CTL_KERN query.
    shdw_bootargs_mib_resolved = YES;
  }

  if (shdw_bootargs_mib[0] != 0 && namelen == 2 &&
      name[0] == shdw_bootargs_mib[0] && name[1] == shdw_bootargs_mib[1]) {
    return SHADW_PROC_MIB_BOOTARGS;
  }

  if (namelen < 3) {
    return SHADW_PROC_MIB_NONE;
  }

  if (name[1] == KERN_PROC) {
    // Supported list selectors: ALL (3-element MIB; some callers append
    // a legacy 4th zero element) and PGRP/TTY/UID/RUID (selector value
    // + exactly one argument). SESSION and LCID are absent: the kernel
    // answers ENOTSUP for them, so they pass through untouched.
    if (name[2] == KERN_PROC_ALL) {
      if (namelen == 3 || (namelen == 4 && name[3] == 0)) {
        return SHADW_PROC_MIB_LIST;
      }

      return SHADW_PROC_MIB_NONE;
    }

    if ((name[2] == KERN_PROC_PGRP || name[2] == KERN_PROC_TTY ||
         name[2] == KERN_PROC_UID || name[2] == KERN_PROC_RUID) &&
        namelen == 4) {
      return SHADW_PROC_MIB_LIST;
    }

    if (name[2] == KERN_PROC_PID && namelen == 4) {
      if (name[3] == (int)getpid()) {
        return SHADW_PROC_MIB_PID_SELF;
      }

      if (name[3] > 0) {
        return SHADW_PROC_MIB_PID_OTHER;
      }

      // Non-positive pid: not our record and not a classifiable
      // other — pass through untouched.
      return SHADW_PROC_MIB_NONE;
    }

    return SHADW_PROC_MIB_NONE;
  }

  // KERN_PROCARGS (legacy) and KERN_PROCARGS2 are direct CTL_KERN
  // children: {CTL_KERN, KERN_PROCARGS(2), pid}. The legacy channel
  // carries the same launch argv/envp, so it classifies the same and the
  // hook bodies share shdw_procargs2_filter. Numbers are literals: the
  // theos SDK only defines KERN_PROCARGS2 under __APPLE_API_UNSTABLE,
  // and KERN_PROCARGS is always 38 (sysctl.h name list position).
  if ((name[1] == 38 || name[1] == 49) && namelen == 3) {
    BOOL isArgs2 = (name[1] == 49);

    if (name[2] == (int)getpid()) {
      return isArgs2 ? SHADW_PROC_MIB_ARGS2_SELF : SHADW_PROC_MIB_ARGS_SELF;
    }

    if (name[2] > 0) {
      return isArgs2 ? SHADW_PROC_MIB_ARGS2_OTHER : SHADW_PROC_MIB_ARGS_OTHER;
    }
  }

  return SHADW_PROC_MIB_NONE;
}

// --- kern.bootargs answer ---------------------------------------------------

int shdw_bootargs_filtered(void *oldp, size_t *oldlenp) {
  if (!oldlenp) {
    errno = EFAULT;
    return -1;
  }

  if (!oldp) {
    // Size-only query: an empty string is one NUL byte.
    *oldlenp = 1;
    return 0;
  }

  if (*oldlenp < 1) {
    *oldlenp = 1;
    errno = ENOMEM;
    return -1;
  }

  ((char *)oldp)[0] = '\0';
  *oldlenp = 1;
  return 0;
}
