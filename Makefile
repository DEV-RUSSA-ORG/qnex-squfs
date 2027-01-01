# SPDX-License-Identifier: GPL-3.0
CXX      ?= g++
CXXFLAGS ?= -O2 -g -std=c++17 -Wall -Wextra -Werror -Iinclude -msse4.2 -MMD -MP -pthread
LDLIBS   := -lgcrypt -pthread
# Fallback для хостов без libgcrypt-dev (напр. ai.lan): линкуемся с versioned .so.
ifeq ($(wildcard /usr/lib/x86_64-linux-gnu/libgcrypt.so),)
  ifneq ($(wildcard /usr/lib/x86_64-linux-gnu/libgcrypt.so.20),)
    LDLIBS := /usr/lib/x86_64-linux-gnu/libgcrypt.so.20 -pthread
  endif
endif

BUILD    := build
LIB_OBJS := $(BUILD)/squfs_crypto.o $(BUILD)/squfs_image.o $(BUILD)/squfs_wal.o \
            $(BUILD)/squfs_verify.o $(BUILD)/squfs_probe.o $(BUILD)/squfs_torus.o $(BUILD)/qnex_abi.o \
            $(BUILD)/squfs_meta.o $(BUILD)/squfs_bitmap.o $(BUILD)/squfs_inode.o \
            $(BUILD)/squfs_dir.o $(BUILD)/squfs_fs.o $(BUILD)/squfs_qmem.o \
            $(BUILD)/squfs_net.o $(BUILD)/squfs_scsi.o $(BUILD)/squfs_target_iscsi.o \
            $(BUILD)/squfs_nfsd.o $(BUILD)/squfs_smbd.o $(BUILD)/squfs_backend.o $(BUILD)/squfs_tier.o \
            $(BUILD)/squfs_cas.o $(BUILD)/squfs_snap.o $(BUILD)/squfs_rep.o \
            $(BUILD)/squfs_failmodel.o $(BUILD)/squfs_pqc.o $(BUILD)/squfs_mtele.o \
            $(BUILD)/squfs_spsc.o $(BUILD)/squfs_domguard.o
BINS     := $(BUILD)/squfs $(BUILD)/squfs-probe $(BUILD)/squfs-verify $(BUILD)/squfs-target $(BUILD)/squfs-nfsd $(BUILD)/squfs-smbd
TESTS    := $(BUILD)/test_streebog $(BUILD)/test_secded $(BUILD)/test_geometry $(BUILD)/test_superblock \
            $(BUILD)/test_wal_crash $(BUILD)/test_corruption $(BUILD)/test_probe \
            $(BUILD)/test_abi_negotiation $(BUILD)/test_qnex_kernel $(BUILD)/test_wal_vm \
            $(BUILD)/test_bitmap $(BUILD)/test_inode $(BUILD)/test_dir \
            $(BUILD)/test_namespace $(BUILD)/test_wal_ns_crash $(BUILD)/test_qmem_gf2 \
            $(BUILD)/test_scsi_engine $(BUILD)/test_iscsi_target $(BUILD)/test_nfsd $(BUILD)/test_smbd \
            $(BUILD)/test_torus_tele $(BUILD)/test_cas $(BUILD)/test_cas_hardening $(BUILD)/test_tier \
            $(BUILD)/test_backends $(BUILD)/test_vfs_extentmap $(BUILD)/test_vfs_hash $(BUILD)/test_vfs_statfs \
            $(BUILD)/test_snap $(BUILD)/test_snap_crash $(BUILD)/test_snap_gc $(BUILD)/test_snap_data_extent $(BUILD)/test_meta_fuzz \
            $(BUILD)/test_qmem_kmod_diff $(BUILD)/test_qmem_kmod_lifecycle $(BUILD)/test_rep_fencing \
            $(BUILD)/test_failmodel $(BUILD)/test_pqc $(BUILD)/test_mtele $(BUILD)/test_tele_ref_e2e \
            $(BUILD)/test_split_brain $(BUILD)/test_spsc

# ЭТАП 5 (autonomous stage5), task a: domain access graph D0..D7 — isolated
# access contexts over volumes/extents with explicit one-way bridges (ADR-121).
# task b: REST gateway (HTTP/JSON over CLI semantics, embedded mini-server).
# task c: gRPC contract — idl/squfs.proto + checked-in codegen stub (no
# protobuf toolchain in the container; ADR-121 sec. gRPC).
# task d: Prometheus metrics registry + /metrics on the REST gateway.
# task e: CSI adapter contract over squfs images as file targets.
# task f: LLM policy hooks + fail-open recovery (emergency mode).
STAGE5_OBJS  := $(BUILD)/squfs_domains.o $(BUILD)/squfs_rest.o $(BUILD)/squfs_grpc_stub.o \
                $(BUILD)/squfs_metrics.o $(BUILD)/squfs_csi.o $(BUILD)/squfs_llm.o
LIB_OBJS     += $(STAGE5_OBJS)
STAGE5_TESTS := $(BUILD)/test_domains $(BUILD)/test_rest $(BUILD)/test_grpc_stub \
                $(BUILD)/test_metrics $(BUILD)/test_csi $(BUILD)/test_llm \
                $(BUILD)/test_domguard
TESTS        += $(STAGE5_TESTS)
all: $(STAGE5_TESTS) $(BUILD)/squfs-rest
DEPS     := $(LIB_OBJS:.o=.d) $(TESTS:=.d)

# TSan contour (ADR-117): every object linked into a TSan binary must be
# instrumented, so the library objects are rebuilt in a separate tree.
# Targets: factually multithreaded tests only (test_qnex_kernel needs the
# kernel module device and is covered by the VM contour instead).
TSAN_BUILD    := $(BUILD)/tsan
TSAN_CXXFLAGS := -fsanitize=thread -g -O1 -std=c++17 -Wall -Wextra -Werror -Iinclude -msse4.2 -MMD -MP -pthread
TSAN_LIB_OBJS := $(LIB_OBJS:$(BUILD)/%=$(TSAN_BUILD)/%)
TSAN_TESTS    := $(TSAN_BUILD)/test_cas_hardening $(TSAN_BUILD)/test_iscsi_target $(TSAN_BUILD)/test_snap_gc \
                 $(TSAN_BUILD)/test_smbd \
                 $(TSAN_BUILD)/test_rep_fencing $(TSAN_BUILD)/test_pqc $(TSAN_BUILD)/test_split_brain \
                 $(TSAN_BUILD)/test_spsc
# task b: the REST gateway server is factually multithreaded (thread per
# connection) -> mandatory TSan contour target (ADR-117).
# task d: the metrics registry is shared across the server's connection
# threads -> TSan contour target as well.
TSAN_TESTS    += $(TSAN_BUILD)/test_rest $(TSAN_BUILD)/test_metrics
# Patch-release rule (1.0.4): delta regression tests join the mandatory
# TSan contour (precedent: test_snap_data_extent, clean on 1.0.2/1.0.3).
TSAN_TESTS    += $(TSAN_BUILD)/test_snap_data_extent
DEPS         += $(TSAN_LIB_OBJS:.o=.d)

.PHONY: all clean test kmod tsan
all: $(BINS) $(TESTS)

-include $(DEPS)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/squfs: src/squfs_cli.cpp $(LIB_OBJS) | $(BUILD)
	$(CXX) $(CXXFLAGS) $< $(LIB_OBJS) -o $@ $(LDLIBS)

$(BUILD)/squfs-probe: $(BUILD)/squfs
	ln -sf squfs $@

$(BUILD)/squfs-verify: $(BUILD)/squfs
	ln -sf squfs $@

# ЭТАП 3: iSCSI target daemon (Canon G.1 Front-End gateway) over ScsiEngine.
$(BUILD)/squfs-target: src/squfs_target_main.cpp $(LIB_OBJS) | $(BUILD)
	$(CXX) $(CXXFLAGS) $< $(LIB_OBJS) -o $@ $(LDLIBS)

# ЭТАП 3 (внутренняя волна разработки): NFSv3 userspace Front-End gateway (RFC 1813 + MOUNTv3).
$(BUILD)/squfs-nfsd: src/squfs_nfsd_main.cpp $(LIB_OBJS) | $(BUILD)
	$(CXX) $(CXXFLAGS) $< $(LIB_OBJS) -o $@ $(LDLIBS)

# ЭТАП 3 (stage3): SMB2.1 userspace Front-End gateway (MS-SMB2, ADR-119).
$(BUILD)/squfs-smbd: src/squfs_smbd_main.cpp $(LIB_OBJS) | $(BUILD)
	$(CXX) $(CXXFLAGS) $< $(LIB_OBJS) -o $@ $(LDLIBS)

# ЭТАП 5 (task b): embedded REST gateway daemon (squfs_rest, ADR-121).
$(BUILD)/squfs-rest: src/squfs_rest_main.cpp $(LIB_OBJS) | $(BUILD)
	$(CXX) $(CXXFLAGS) $< $(LIB_OBJS) -o $@ $(LDLIBS)

# squfs-populator: host-side import дерева в SQUFS01-том (перенос из integration, ADR-2026-12-18-004).
$(BUILD)/squfs-populator: src/squfs_populator.cpp $(LIB_OBJS) | $(BUILD)
	$(CXX) $(CXXFLAGS) $< $(LIB_OBJS) -o $@ $(LDLIBS)

$(BUILD)/test_%: tests/test_%.cpp $(LIB_OBJS) | $(BUILD)
	$(CXX) $(CXXFLAGS) -Ikmod $< $(LIB_OBJS) -o $@ $(LDLIBS)

$(TSAN_BUILD):
	mkdir -p $(TSAN_BUILD)

$(TSAN_BUILD)/%.o: src/%.cpp | $(TSAN_BUILD)
	$(CXX) $(TSAN_CXXFLAGS) -c $< -o $@

$(TSAN_BUILD)/test_%: tests/test_%.cpp $(TSAN_LIB_OBJS) | $(TSAN_BUILD)
	$(CXX) $(TSAN_CXXFLAGS) -Ikmod $< $(TSAN_LIB_OBJS) -o $@ $(LDLIBS)

# Keep the instrumented objects: pattern-rule products are otherwise deleted
# as intermediates after linking, forcing a full rebuild on every run.
.SECONDARY: $(TSAN_LIB_OBJS)

# TSan contour (ADR-117): instrumented multithreaded targets for run-tsan.sh.
tsan: $(TSAN_TESTS)

# RW VFS wave (autonomous rwvfs): user-space model tests for the squfs_rw
# kernel write path. Additive block: the existing pattern rule builds the
# binaries, `all` only gains the prerequisites here.
RW_TESTS := $(BUILD)/test_vfs_rw_alloc $(BUILD)/test_vfs_rw_rename \
            $(BUILD)/test_vfs_rw_truncate $(BUILD)/test_vfs_rw_write
all: $(RW_TESTS)

# --- ЭТАП 6 (stage6, wave squfs-autonomous-stage6): accelerator framework ---
# NASM hot paths build only on x86_64 hosts; everywhere else the "c" plugin
# is the whole story. Additive block: existing lists/rules are only appended.
ARCH := $(shell uname -m)
ifeq ($(ARCH),x86_64)
NASM_OBJS := $(BUILD)/nasm/squfs_crc32c.o $(BUILD)/nasm/squfs_copy.o $(BUILD)/nasm/squfs_gf2.o
else
NASM_OBJS :=
endif
TSAN_NASM_OBJS := $(NASM_OBJS:$(BUILD)/%=$(TSAN_BUILD)/%)

LIB_OBJS += $(BUILD)/squfs_accel.o $(BUILD)/squfs_accel_c.o $(BUILD)/squfs_accel_nasm.o \
            $(BUILD)/squfs_bench.o $(NASM_OBJS)
TSAN_LIB_OBJS += $(TSAN_BUILD)/squfs_accel.o $(TSAN_BUILD)/squfs_accel_c.o \
                 $(TSAN_BUILD)/squfs_accel_nasm.o $(TSAN_BUILD)/squfs_bench.o $(TSAN_NASM_OBJS)
TESTS += $(BUILD)/test_accel $(BUILD)/test_nasm_diff $(BUILD)/test_bench
DEPS  += $(NASM_OBJS:.o=.d)

# The original test/bin/TSan link rules were parsed before these objects
# entered LIB_OBJS/TSAN_LIB_OBJS; their recipes expand those variables
# lazily, so the new objects must be made explicit prerequisites here
# (append-only: no existing rule is rewritten).
$(BINS) $(TESTS): $(BUILD)/squfs_accel.o $(BUILD)/squfs_accel_c.o $(BUILD)/squfs_accel_nasm.o $(BUILD)/squfs_bench.o $(NASM_OBJS)
$(TSAN_TESTS): $(TSAN_BUILD)/squfs_accel.o $(TSAN_BUILD)/squfs_accel_c.o $(TSAN_BUILD)/squfs_accel_nasm.o $(TSAN_BUILD)/squfs_bench.o $(TSAN_NASM_OBJS)

# The original `all:` line was parsed before this += took effect, so the new
# tests are wired into all explicitly (same pattern as RW_TESTS above).
all: $(BUILD)/test_accel $(BUILD)/test_nasm_diff $(BUILD)/test_bench

$(BUILD)/nasm/%.o: nasm/%.asm | $(BUILD)
	mkdir -p $(BUILD)/nasm
	nasm -f elf64 $< -o $@

$(TSAN_BUILD)/nasm/%.o: nasm/%.asm | $(TSAN_BUILD)
	mkdir -p $(TSAN_BUILD)/nasm
	nasm -f elf64 $< -o $@

# Pattern-rule products not mentioned textually are deleted as intermediates
# (same reason as the .SECONDARY line for the TSAN tree above).
.SECONDARY: $(NASM_OBJS) $(TSAN_NASM_OBJS)

all: $(BUILD)/squfs-bench

$(BUILD)/squfs-bench: src/squfs_bench_main.cpp $(LIB_OBJS) | $(BUILD)
	$(CXX) $(CXXFLAGS) $< $(LIB_OBJS) -o $@ $(LDLIBS)

# --- Release-audit wave (squfs-autonomous-release-audit): REAL gRPC serving ---
# side of idl/squfs.proto (ADR-123 proposal). Generated protobuf/gRPC codegen
# is checked in under src/gen (protoc 3.21.12 + grpc_cpp_plugin 1.51.1,
# Debian 12); regenerate with `make grpcgen` in the builder container. The
# generated objects are compiled without -Werror (third-party codegen is not
# warning-clean) and only the gRPC targets link grpc/protobuf libraries,
# which the canon build image gains per RELEASE-CANON-GAP-grpc.md.
GRPC_GEN      := $(BUILD)/gen/squfs.pb.o $(BUILD)/gen/squfs.grpc.pb.o
GRPC_CPPFLAGS := $(shell pkg-config --cflags grpc++ protobuf 2>/dev/null)
GRPC_LDLIBS   := $(shell pkg-config --libs grpc++ protobuf 2>/dev/null || echo -lgrpc++ -lprotobuf -lgpr -lgrpc -labsl_raw_logging_internal)

all: $(BUILD)/squfs-grpcd $(BUILD)/test_grpc_e2e

$(BUILD)/gen:
	mkdir -p $(BUILD)/gen

$(BUILD)/gen/%.o: src/gen/%.cc | $(BUILD)/gen
	$(CXX) -O2 -g -std=c++17 -fPIC -Iinclude -Isrc/gen $(GRPC_CPPFLAGS) -c $< -o $@

$(BUILD)/squfs_grpc_server.o: src/squfs_grpc_server.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) $(GRPC_CPPFLAGS) -Isrc/gen -c $< -o $@

$(BUILD)/squfs-grpcd: src/squfs_grpc_main.cpp $(BUILD)/squfs_grpc_server.o $(GRPC_GEN) $(LIB_OBJS) | $(BUILD)
	$(CXX) $(CXXFLAGS) $(GRPC_CPPFLAGS) -Isrc/gen $< $(BUILD)/squfs_grpc_server.o $(GRPC_GEN) $(LIB_OBJS) -o $@ $(LDLIBS) $(GRPC_LDLIBS)

$(BUILD)/test_grpc_e2e: tests/test_grpc_e2e.cpp $(BUILD)/squfs_grpc_server.o $(GRPC_GEN) $(LIB_OBJS) | $(BUILD)
	$(CXX) $(CXXFLAGS) $(GRPC_CPPFLAGS) -Isrc/gen $< $(BUILD)/squfs_grpc_server.o $(GRPC_GEN) $(LIB_OBJS) -o $@ $(LDLIBS) $(GRPC_LDLIBS)

# Regenerate src/gen from idl/squfs.proto (needs the builder image WITH the
# protobuf/grpc toolchain installed; the gate runs with --network=none and
# builds from the checked-in codegen).
.PHONY: grpcgen
grpcgen:
	podman run --rm -v "$$PWD:/work:Z" -w /work localhost/squfs-r1r2-builder:debian12 bash -c \
	    "mkdir -p src/gen && protoc --cpp_out=src/gen -Iidl idl/squfs.proto && protoc --grpc_out=src/gen -Iidl --plugin=protoc-gen-grpc=\$$(which grpc_cpp_plugin) idl/squfs.proto"

kmod:
	$(MAKE) -C kmod

test: all
	./tests/run-tests.sh

clean:
	rm -rf $(BUILD)
	$(MAKE) -C kmod clean 2>/dev/null || true
