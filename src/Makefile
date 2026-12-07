EXTRA_CFLAGS += -g -fno-reorder-functions
src ?= $(PWD)

obj-m := igloo.o

# --- Faithful-rehost profile (see src/Kconfig) ------------------------------
# In-tree builds read these from the kernel .config. Out-of-tree faithful builds
# (kernelsmith buildModule) cannot see this module's Kconfig, so they pass the
# symbols on the make command line, e.g.
#   make ... CONFIG_IGLOO_FAITHFUL_NO_KALLSYMS=y
# Either way we mirror each selected symbol into a -D define so the C sources can
# #ifdef on it regardless of where it came from. Command-line variables
# propagate through MAKEFLAGS to the inner kbuild pass, so object selection below
# is consistent across both passes of a wrapper build.
# NO_KALLSYMS implies FAITHFUL, and (by default) the OSI-minimal object set.
# Use := (not ?=): a bare `?=` would DEFINE the var as empty and defeat a later
# `?= y`. A command-line CONFIG_IGLOO_OSI_MINIMAL=n still wins here, because
# command-line assignments override a makefile := (so the minimal set can be
# opted out of even under NO_KALLSYMS). An unset symbol compares as empty in the
# ifeq tests below, which is the intended "off".
ifeq ($(CONFIG_IGLOO_FAITHFUL_NO_KALLSYMS),y)
  CONFIG_IGLOO_FAITHFUL := y
  CONFIG_IGLOO_OSI_MINIMAL := y
endif

ifeq ($(CONFIG_IGLOO_FAITHFUL),y)
  EXTRA_CFLAGS += -DCONFIG_IGLOO_FAITHFUL=1
endif
# A vendor memory map with no vanilla equivalent, from stock-binary facts
# (see compat-2.6.36/kl_compat.h).
ifneq ($(KL_PAGE_OFFSET),)
EXTRA_CFLAGS += -DKL_PAGE_OFFSET=$(KL_PAGE_OFFSET)
endif
ifneq ($(KL_PHYS_OFFSET),)
EXTRA_CFLAGS += -DKL_PHYS_OFFSET=$(KL_PHYS_OFFSET)
endif
# Pre-3.x vendor kernels (2.6.36): headers the 4.x+ sources expect, forced-in
# API shims, and C99 (the era's default is gnu89) with gnu89 inline semantics
# so the kernel's own extern-inline headers keep their meaning.
ifneq ($(IGLOO_COMPAT_DIR),)
  EXTRA_CFLAGS += -I$(IGLOO_COMPAT_DIR) -include $(IGLOO_COMPAT_DIR)/kl_compat.h \
                  -std=gnu99 -fgnu89-inline
endif
ifeq ($(CONFIG_IGLOO_FAITHFUL_NO_KALLSYMS),y)
  EXTRA_CFLAGS += -DCONFIG_IGLOO_FAITHFUL_NO_KALLSYMS=1
  # The kernel doesn't export kallsyms_lookup_name: look names up in the table
  # the host passes as ksyms= (portal/kl_ksyms.c) instead.
  EXTRA_CFLAGS += -Dkallsyms_lookup_name=kl_ksym_lookup
endif
ifeq ($(CONFIG_IGLOO_OSI_MINIMAL),y)
  EXTRA_CFLAGS += -DCONFIG_IGLOO_OSI_MINIMAL=1 -fno-stack-protector
endif
ifeq ($(CONFIG_IGLOO_EXACT_HEADERS),y)
  EXTRA_CFLAGS += -DCONFIG_IGLOO_EXACT_HEADERS=1
endif
ifeq ($(CONFIG_IGLOO_KL_MEM),y)
  EXTRA_CFLAGS += -DKL_HAVE_MEM=1
endif
ifeq ($(CONFIG_IGLOO_KL_SYSCALLS),y)
  EXTRA_CFLAGS += -DKL_HAVE_SYSCALLS=1
endif
ifeq ($(CONFIG_IGLOO_KL_FFI),y)
  EXTRA_CFLAGS += -DKL_HAVE_FFI=1
endif
ifeq ($(CONFIG_IGLOO_KL_BRIDGE),y)
  EXTRA_CFLAGS += -DKL_HAVE_BRIDGE=1
endif
ifeq ($(CONFIG_IGLOO_KL_SOCK),y)
  EXTRA_CFLAGS += -DKL_HAVE_SOCK=1
endif
ifeq ($(CONFIG_IGLOO_KL_NETDEVS),y)
  EXTRA_CFLAGS += -DKL_HAVE_NETDEVS=1
endif
ifeq ($(CONFIG_IGLOO_KL_DEVFS),y)
  EXTRA_CFLAGS += -DKL_HAVE_DEVFS=1
endif

# Faithful builds have no drivers/igloobase in the vendor kernel tree, so the
# base API headers (igloo.h, igloo_syscall_macros.h) that donor builds pick up
# via -I$(srctree)/drivers/igloobase are carried in the repo instead.
ifeq ($(CONFIG_IGLOO_FAITHFUL),y)
  EXTRA_CFLAGS += -I$(PWD)/faithful-base
endif

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)
ARCH ?= x86_64
CROSS_COMPILE ?=
EXTRA_CFLAGS += -I$(srctree)/drivers/igloobase \
			 -I$(PWD)/ \
			 -I$(PWD)/portal \
			 -I$(PWD)/hyperfs \
			 -I$(PWD)/hooks

ifeq ($(CONFIG_IGLOO_OSI_MINIMAL),y)

# Faithful OSI-minimal: only the units that link against a bare vendor kernel.
# kl_min_stubs.o supplies FAIL-stubs for the dropped ops (keeping the op ENUM
# whole) plus minimal task-lookup helpers.
igloo-objs := igloo_hc.o \
	portal/portal.o portal/portal_osi.o portal/portal_offsets.o \
	portal/scope.o portal/kl_faithful.o portal/kl_min_stubs.o
ifeq ($(CONFIG_IGLOO_FAITHFUL_NO_KALLSYMS),y)
  igloo-objs += portal/kl_ksyms.o
endif

# Optional real units on top of the minimal set (CONFIG_IGLOO_KL_<UNIT>=y on the
# make command line); each replaces its FAIL-stubs in kl_min_stubs.c.
ifeq ($(CONFIG_IGLOO_KL_MEM),y)
  igloo-objs += portal/portal_mem.o
endif
ifeq ($(CONFIG_IGLOO_KL_SYSCALLS),y)
  igloo-objs += hooks/syscalls_hc.o portal/portal_syscall.o portal/portalcall_fastpath.o
endif
ifeq ($(CONFIG_IGLOO_KL_FFI),y)
  igloo-objs += portal/portal_ffi.o
endif
ifeq ($(CONFIG_IGLOO_KL_BRIDGE),y)
  igloo-objs += portal/kl_bridge.o
endif
ifeq ($(CONFIG_IGLOO_KL_SOCK),y)
  igloo-objs += hooks/sock_hc.o portal/kl_sock_ops.o
endif
ifeq ($(CONFIG_IGLOO_KL_NETDEVS),y)
  igloo-objs += netdevs/igloonet.o portal/portal_net.o
endif
# devfs pseudofiles: the device nodes plus the trampolines their Python-modeled
# fops call through (kffi.callback).
ifeq ($(CONFIG_IGLOO_KL_DEVFS),y)
  igloo-objs += portal/portal_devfs.o portal/portal_tramp.o
endif

else

# Full build. kl_min_stubs.c is minimal-profile-only (its stubs would collide
# with the real handlers); kl_faithful.c is kept (it provides the kl_* helper
# pointers every profile's call sites use, and is inert unless CONFIG_IGLOO_*).
PORTAL_SRCS := $(filter-out $(src)/portal/portal_tramp_gen.c, $(wildcard $(src)/portal/*.c))
PORTAL_SRCS := $(filter-out $(src)/portal/kl_min_stubs.c, $(PORTAL_SRCS))
PORTAL_OBJS := $(patsubst $(src)/%.c,%.o,$(PORTAL_SRCS))

igloo-objs += igloo_hc.o hooks/syscalls_hc.o hooks/ioctl_hc.o \
        hooks/sock_hc.o hooks/uname_hc.o hooks/block_mounts.o \
		hooks/igloo_open.o hooks/signal_hc.o hooks/exit_hc.o \
		hyperfs/hyperfs.o \
		netdevs/igloonet.o \
		$(PORTAL_OBJS)

endif

PORTAL_TRAMP_GEN := $(src)/portal/portal_tramp_gen.h
PORTAL_FFI_GEN := $(src)/portal/ffi_stubs_generated.h

$(PORTAL_TRAMP_GEN): $(src)/../scripts/gen_portal_tramp.py
	python3 $< > $@

$(PORTAL_FFI_GEN): $(src)/../scripts/gen_ffi_stubs.py
	python3 $< $@

ifeq ($(CONFIG_IGLOO_OSI_MINIMAL),y)
# The minimal object set includes neither portal_tramp.c nor, unless
# CONFIG_IGLOO_KL_FFI adds it back, portal_ffi.c, so skip the codegen they
# don't need (it also needs python3; pre-generate the header where the build
# has none).
all: $(if $(filter y,$(CONFIG_IGLOO_KL_FFI)),$(PORTAL_FFI_GEN)) \
     $(if $(filter y,$(CONFIG_IGLOO_KL_DEVFS)),$(PORTAL_TRAMP_GEN))
	$(MAKE) -C $(KDIR) M=$(PWD) ARCH=$(ARCH) EXTRA_CFLAGS="$(EXTRA_CFLAGS)" \
		CROSS_COMPILE=$(CROSS_COMPILE) modules
else
all: $(PORTAL_TRAMP_GEN) $(PORTAL_FFI_GEN)
	$(MAKE) -C $(KDIR) M=$(PWD) ARCH=$(ARCH) EXTRA_CFLAGS="$(EXTRA_CFLAGS)" \
		CROSS_COMPILE=$(CROSS_COMPILE) modules
endif

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) ARCH=$(ARCH) CROSS_COMPILE=$(CROSS_COMPILE) clean
