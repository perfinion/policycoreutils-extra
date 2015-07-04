# Installation directories.
PREFIX ?= $(DESTDIR)/usr
ETCDIR ?= $(DESTDIR)/etc
BINDIR ?= $(PREFIX)/bin
SBINDIR ?= $(PREFIX)/sbin
SHLIBDIR ?= $(DESTDIR)/lib/rc
AUDITH ?= n
PAMH ?= n

ifeq ($(AUDITH),y)
	CFLAGS += -DUSE_AUDIT
	LDLIBS += -laudit
endif

ifeq ($(PAMH),y)
	override CFLAGS += -DUSE_PAM
	LDLIBS += -lpam -lpam_misc
endif

TARGETS = runscript_selinux.so rmfilecon selinuxconfig setexeccon sestatus.conf
INSTALLTARGETS = $(patsubst %,install-%,$(TARGETS))

override CFLAGS += -Wall -Werror

.PHONY: all install clean $(INSTALLTARGETS)

all: $(TARGETS)

runscript_selinux.so: runscript_selinux.c
	$(CC) $(CFLAGS) -fPIC -shared -o $@ $^ -Wl,-soname,$@ $(LDFLAGS) -lselinux -lcrypt -ldl $(LDLIBS)

selinuxconfig: selinuxconfig.c
	$(CC) $(CFLAGS) -o $@ $@.c $(LDFLAGS) -lselinux

sestatus: sestatus.c
	$(CC) $(CFLAGS) -o $@ $@.c $(LDFLAGS) -lselinux

setexeccon: setexeccon.c
	$(CC) $(CFLAGS) -o $@ $@.c $(LDFLAGS) -lselinux

toggle_bool: toggle_bool.c
	$(CC) $(CFLAGS) -o $@ $@.c $(LDFLAGS) -lselinux

install: $(INSTALLTARGETS)

install-runscript_selinux.so: runscript_selinux.so
	test -d $(SHLIBDIR) || install -m 755 -d $(SHLIBDIR)
	install -m 0755 runscript_selinux.so $(SHLIBDIR)

install-selinuxconfig: selinuxconfig
	test -d $(SBINDIR) || install -m 755 -d $(SBINDIR)
	install -m 0755 selinuxconfig $(SBINDIR)

install-sestatus: sestatus
	test -d $(SBINDIR) || install -m 755 -d $(SBINDIR)
	install -m 0755 sestatus $(SBINDIR)

install-sestatus.conf: sestatus.conf
	test -d $(ETCDIR) || install -m 755 -d $(ETCDIR)
	install -m 0644 sestatus.conf $(ETCDIR)

install-setexeccon: setexeccon
	test -d $(SBINDIR) || install -m 755 -d $(SBINDIR)
	install -m 0755 setexeccon $(SBINDIR)

install-rmfilecon: rmfilecon
	test -d $(SBINDIR) || install -m 755 -d $(SBINDIR)
	install -m 0755 rmfilecon $(SBINDIR)

install-toggle_bool: toggle_bool
	test -d $(SBINDIR) || install -m 755 -d $(SBINDIR)
	install -m 0755 toggle_bool $(SBINDIR)

clean: 
	-rm -f rmfilecon runscript_selinux.so selinuxconfig sestatus setexeccon toggle_bool
