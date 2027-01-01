# Public host checks (see tests/README.md). The engine-linked harness lives
# outside this repo and is not part of this target.

verify-path-rewrite:
	@bin=$$(mktemp /tmp/shadow-rewrite-XXXXXX); trap 'rm -f "$$bin"' EXIT; \
	$(CC) -std=c99 -Wall -Wextra -o "$$bin" \
		verify-path-rewrite.c ../src/ShadowCore.dylib/hooks/Universal/path_rewrite.c && "$$bin"

verify-realpath-buffer:
	@bin=$$(mktemp /tmp/shadow-realpath-buffer-XXXXXX); trap 'rm -f "$$bin"' EXIT; \
	$(CC) -std=c99 -Wall -Wextra -o "$$bin" \
		verify-realpath-buffer.c ../src/ShadowCore.dylib/hooks/Universal/path_rewrite.c && "$$bin"

verify-at-path-rewrite:
	python3 verify-at-path-rewrite.py

verify-chflags:
	python3 verify-chflags.py

verify-foundation-read-errors:
	python3 verify-foundation-read-errors.py

verify-path-standardize:
	python3 verify-path-standardize.py

verify-fd-path-freshness:
	python3 verify-fd-path-freshness.py

verify-proc-policy:
	python3 verify-proc-policy.py

verify-svc-self-image:
	python3 verify-svc-self-image.py

verify-svc-arena:
	python3 verify-svc-arena.py

verify-svc-dispatch:
	python3 verify-svc-dispatch.py

verify-svc-mach-traps:
	python3 verify-svc-mach-traps.py

verify-svc-transitions:
	python3 verify-svc-transitions.py

verify-svc-jit:
	python3 verify-svc-jit.py

verify-sandbox-sockets:
	python3 verify-sandbox-sockets.py

verify-accessx-filter:
	python3 verify-accessx-filter.py

verify-mount-filter:
	@bin=$$(mktemp /tmp/shadow-mount-filter-XXXXXX); trap 'rm -f "$$bin"' EXIT; \
	$(CC) -std=c99 -Wall -Wextra -o "$$bin" verify-mount-filter.c && "$$bin"

verify-image-span:
	python3 verify-image-span.py

verify-procargs-filter:
	python3 verify-procargs-filter.py

verify-rebind-repair:
	@bin=$$(mktemp /tmp/shadow-rebind-XXXXXX); trap 'rm -f "$$bin"' EXIT; \
	$(CC) -std=c99 -Wall -Wextra -pthread -o "$$bin" verify-rebind-repair.c && "$$bin"

verify-import-slot-guard:
	python3 verify-import-slot-guard.py

verify-copy-source-policy:
	python3 verify-copy-source-policy.py

verify-open-family:
	python3 verify-open-family.py

lane-contract:
	sh verify-lane-contract.sh

hook-matrix:
	sh verify-hook-matrix.sh

hook-matrix-selftest:
	@log=$$(mktemp /tmp/shadow-matrix-selftest-XXXXXX); trap 'rm -f "$$log"' EXIT; \
	if sh verify-hook-matrix.sh --selftest-drift >"$$log" 2>&1; then \
		echo 'MATRIX SELFTEST: stale entry was not detected'; exit 1; \
	fi; \
	grep -q 'MATRIX STALE' "$$log" || { \
		echo 'MATRIX SELFTEST: failure was not the stale-entry path'; exit 1; }

syscall-meta:
	sh verify-syscall-meta.sh

settings-structure:
	sh verify-settings-structure.sh

# Optional Foundation check; requires macOS Foundation or GNUstep/libobjc2.
settings-behavior:
	python3 verify-settings-behavior.py $(if $(GNUSTEP_IMAGE),--docker $(GNUSTEP_IMAGE),)

jb-identifiers:
	python3 verify-jb-identifiers.py

verify-environment-storage:
	python3 verify-environment-storage.py

verify-rules-generation:
	python3 verify-rules-generation.py

verify-plugin-table:
	python3 verify-plugin-table.py

verify-binary-compat:
	bash BinaryCompatTests.sh

maintainer-scripts:
	sh MaintainerScriptTests.sh

THEOS ?= /opt/theos
export THEOS

# Every target is phony; `test` runs all but the optional settings-behavior.
TESTS := $(shell sed -n 's/^\([A-Za-z0-9_-]*\):.*/\1/p' $(lastword $(MAKEFILE_LIST)))
.PHONY: $(TESTS)
test: $(filter-out test settings-behavior,$(TESTS))
