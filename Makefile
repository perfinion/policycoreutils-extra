
SUBDIRS = scripts src

.PHONY: all install clean $(SUBDIRS)

all: $(SUBDIRS)

$(SUBDIRS):
	$(MAKE) -C $@

install:
	@for i in $(SUBDIRS); do \
		$(MAKE) -C $$i $@; \
	done

clean:
	@for i in $(SUBDIRS); do \
		$(MAKE) -C $$i $@; \
	done
