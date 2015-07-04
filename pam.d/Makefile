# Installation directories.
PREFIX ?= ${DESTDIR}/etc
PAMDIR ?= $(PREFIX)/pam.d

TARGETS= newrole run_init

.PHONY: all install clean

all: $(TARGETS)

install: all
	mkdir -p $(PAMDIR)
	install -m 0644 $(TARGETS) $(PAMDIR)

clean:
