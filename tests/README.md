# Shadow public tests

Public tests are pure-C checks plus static contract scripts. They need make, Bash,
a host C compiler, Python 3.7+, and standard shell tools; no device, Docker, iOS SDK, or engine
build is required. The lane/package contract also requires `THEOS` to point to a
directory containing `bin/lane.sh`; a full Theos installation is not required.

| Check | Command |
| --- | --- |
| svc path-rewrite (pure C) | `make -C tests verify-path-rewrite` |
| svc pre-existing JIT snapshot | `make -C tests verify-svc-jit` |
| svc raw Mach VM traps | `make -C tests verify-svc-mach-traps` |
| svc transition ranges and file sharing | `make -C tests verify-svc-transitions` |
| restricted-loopback socket accept/bind/close/listen/connect/connectx/disconnectx/setsockopt/sendto/recvfrom/sendmsg/recvmsg policy (libc + raw syscall, host doubles) | `make -C tests verify-sandbox-sockets` |
| fresh fd/DIR path policy (host doubles) | `make -C tests verify-fd-path-freshness` |
| mount filtering (pure C) | `make -C tests verify-mount-filter` |
| rebind journal/repair (pure C) | `make -C tests verify-rebind-repair` |
| KERN_PROCARGS2 payload filter (kernel-shaped payloads) | `make -C tests verify-procargs-filter` |
| open/opendir/fopen hooks (host doubles) | `make -C tests verify-open-family` |
| lane/package contract | `sh tests/verify-lane-contract.sh` |
| binary compatibility checker (synthetic tool output) | `make -C tests verify-binary-compat` |
| hook→engine matrix drift | `sh tests/verify-hook-matrix.sh` |
| matrix stale-entry detector | `make -C tests hook-matrix-selftest` |
| single plugin registry | `make -C tests verify-plugin-table` |
| raw syscall metadata | `sh tests/verify-syscall-meta.sh` |
| settings structure | `sh tests/verify-settings-structure.sh` |
| JB-identifier arrays (NUL-terminated, non-empty, unique) | `make -C tests jb-identifiers` |
| package maintainer scripts | `make -C tests maintainer-scripts` |

Run all public checks from the repository root:

```sh
make -C tests test
```

CI runs the same aggregate target, so new public checks only need to be added
to `tests/Makefile`. The maintainer-script checks are part of `test`.

The optional `make -C tests settings-behavior` compiles and executes the actual
settings customization/reset helpers, local version reader, symbol guard, release
parser, About getters, and Updates controller with Foundation and UI/network doubles.
It checks zero requests during pane construction/lifecycle, explicit checks and
retries, duplicate-click suppression, cancellation/stale callbacks, inline notes,
and release URL validation. The companion structure check covers all four locales
and removal of the old popup/action.
It requires macOS Foundation or a host GNUstep/libobjc2 toolchain. On Linux,
`make -C tests settings-behavior GNUSTEP_IMAGE=<image>` uses an existing Docker
image containing clang and GNUstep/libobjc2, with networking disabled. Tests use
an in-memory defaults double, not Shadow's domain. This check is not in `test`
or CI and does not exercise UIKit rendering, accessibility, or live networking.

The mount check covers record verdict handling: a ruleset verdict, not a
hardcoded path policy, decides removal and read-only flags.

Binary compatibility checks exercise all four lanes with synthetic Mach-O tool
output, including both deployment-load-command formats. They accept matching
architecture/deployment/ABI fixtures and reject mismatches, legacy lock imports,
and invalid RootHide linking. These test the checker, not actual iOS execution.
Packaged lane builds separately run the checker against their real binaries.

The full engine/detector/adversary/fuzz/device harness is private and
not part of this repo (no URL). The engine-linked batteries were removed
from `tests/Makefile`. For local harness discovery, follow `AGENTS.md`; neither
host checks nor an old harness executable verify the installed iOS harness UI.
