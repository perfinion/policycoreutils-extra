# Installation directories.
PREFIX ?= $(DESTDIR)/usr
BINDIR ?= $(PREFIX)/bin
SBINDIR ?= $(PREFIX)/sbin
INITDIR ?= $(DESTDIR)/etc/init.d

INOTIFYH ?= n

SBINTARGETS=avc_enforcing avc_toggle rlpkg selocal
INITTARGETS=selinux_gentoo mcstransd

ifeq (${INOTIFYH}, y)
	INITTARGETS += restorecond
endif

.PHONY: all install clean

all:

install: all
	mkdir -p $(SBINDIR)
	install -m 0755 $(SBINTARGETS) $(SBINDIR)
	mkdir -p $(INITDIR)
	install -m 0755 $(INITTARGETS) $(INITDIR)

clean:
