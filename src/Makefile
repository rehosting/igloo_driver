EXTRA_CFLAGS += -g -fno-reorder-functions
src ?= $(PWD)

obj-m := igloo.o

# Test-only module parameters that force the portal's fallback paths (see
# portal/portal.c). Off unless the build passes IGLOO_TEST_KNOBS=1, which only
# the flake's kernels-test-knobs output does.
ifeq ($(IGLOO_TEST_KNOBS),1)
EXTRA_CFLAGS += -DIGLOO_TEST_KNOBS
endif

# EXTRA_LDFLAGS += --print-map

# OLD (problematic on older kernels):
# PORTAL_SRCS := $(filter-out portal/portal_tramp_gen.c, $(wildcard portal/*.c))
# PORTAL_OBJS := $(PORTAL_SRCS:.c=.o)

# Use $(src) so wildcard works when Makefile is parsed from isolated out-of-tree builds
PORTAL_SRCS := $(filter-out $(src)/portal/portal_tramp_gen.c, $(wildcard $(src)/portal/*.c))
PORTAL_OBJS := $(patsubst $(src)/%.c,%.o,$(PORTAL_SRCS))

igloo-objs += igloo_hc.o igloo_debug.o hooks/syscalls_hc.o \
        hooks/sock_hc.o hooks/uname_hc.o \
		hooks/igloo_open.o hooks/signal_hc.o hooks/exit_hc.o \
		abi_consts.o \
		netdevs/igloonet.o \
		$(PORTAL_OBJS) portal/portal_tramp_stubs.o

# abi_consts.c only exists to put unreferenced enums in the DWARF (see the file).
CFLAGS_abi_consts.o := -fno-eliminate-unused-debug-types

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)
ARCH ?= x86_64
CROSS_COMPILE ?=
EXTRA_CFLAGS += -I$(srctree)/drivers/igloobase \
			 -I$(PWD)/ \
			 -I$(PWD)/portal \
			 -I$(PWD)/hooks

PORTAL_TRAMP_GEN := $(src)/portal/portal_tramp_gen.h
PORTAL_FFI_GEN := $(src)/portal/ffi_stubs_generated.h

$(PORTAL_TRAMP_GEN): $(src)/../scripts/gen_portal_tramp.py
	python3 $< > $@

$(PORTAL_FFI_GEN): $(src)/../scripts/gen_ffi_stubs.py
	python3 $< $@

all: $(PORTAL_TRAMP_GEN) $(PORTAL_FFI_GEN)
	$(MAKE) -C $(KDIR) M=$(PWD) ARCH=$(ARCH) EXTRA_CFLAGS="$(EXTRA_CFLAGS)" \
		CROSS_COMPILE=$(CROSS_COMPILE) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) ARCH=$(ARCH) CROSS_COMPILE=$(CROSS_COMPILE) clean