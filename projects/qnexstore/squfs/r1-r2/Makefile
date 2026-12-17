# SPDX-License-Identifier: GPL-3.0
CXX      ?= g++
CXXFLAGS ?= -O2 -g -std=c++17 -Wall -Wextra -Werror -Iinclude -msse4.2 -MMD -MP -pthread
LDLIBS   := -lgcrypt -pthread

BUILD    := build
LIB_OBJS := $(BUILD)/squfs_crypto.o $(BUILD)/squfs_image.o $(BUILD)/squfs_wal.o \
            $(BUILD)/squfs_verify.o $(BUILD)/squfs_probe.o $(BUILD)/qnex_abi.o \
            $(BUILD)/squfs_nfsd.o
TESTS    := $(BUILD)/test_streebog $(BUILD)/test_geometry $(BUILD)/test_superblock \
            $(BUILD)/test_wal_crash $(BUILD)/test_corruption $(BUILD)/test_probe \
            $(BUILD)/test_abi_negotiation $(BUILD)/test_qnex_kernel $(BUILD)/test_wal_vm \
            $(BUILD)/test_nfsd
DEPS     := $(LIB_OBJS:.o=.d) $(TESTS:=.d)

.PHONY: all clean test kmod
all: $(BUILD)/squfs $(BUILD)/squfs-probe $(BUILD)/squfs-verify $(BUILD)/squfs-nfsd $(TESTS)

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

# ЭТАП 3 (agent-28): NFSv3 userspace Front-End gateway (RFC 1813 + MOUNTv3).
$(BUILD)/squfs-nfsd: src/squfs_nfsd_main.cpp $(LIB_OBJS) | $(BUILD)
	$(CXX) $(CXXFLAGS) $< $(LIB_OBJS) -o $@ $(LDLIBS)

$(BUILD)/test_%: tests/test_%.cpp $(LIB_OBJS) | $(BUILD)
	$(CXX) $(CXXFLAGS) -Ikmod $< $(LIB_OBJS) -o $@ $(LDLIBS)

kmod:
	$(MAKE) -C kmod

test: all
	./tests/run-tests.sh

clean:
	rm -rf $(BUILD)
	$(MAKE) -C kmod clean 2>/dev/null || true
