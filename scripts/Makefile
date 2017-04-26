# Installation directories.
PREFIX ?= $(DESTDIR)/usr
BINDIR ?= $(PREFIX)/bin
SBINDIR ?= $(PREFIX)/sbin

SBINTARGETS=rlpkg selocal

.PHONY: all install clean

all:

install: all
	mkdir -p $(SBINDIR)
	install -m 0755 $(SBINTARGETS) $(SBINDIR)

clean:
