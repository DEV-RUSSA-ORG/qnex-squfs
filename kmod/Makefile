# SPDX-License-Identifier: GPL-3.0
obj-m += qnex_skel.o
obj-m += qnex.o
obj-m += squfs_vfs_ro.o
obj-m += squfs_vfs_rw.o
obj-m += qnex_qmem.o
ccflags-y += -I$(src)/../include -I$(src)

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
