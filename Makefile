# Builds ./tapoctl, a single executable script that needs only the system
# python3 to run. It is tapoctl.py with the version string filled in.

PYTHON ?= python3
PREFIX ?= /usr/local

VERSION := $(shell git describe --always --dirty --tags 2>/dev/null || echo unknown) \
	$(shell date -u +%Y-%m-%dT%H:%M:%SZ) \
	$(shell id -un)@$(shell hostname)

all: tapoctl

tapoctl: tapoctl.py FORCE
	sed 's|^VERSION = .*|VERSION = "$(strip $(VERSION))"|' tapoctl.py > $@.tmp
	chmod 0755 $@.tmp
	mv $@.tmp $@

install: tapoctl
	install -m 0755 tapoctl $(DESTDIR)$(PREFIX)/bin/tapoctl

test:
	$(PYTHON) -m unittest discover -s tests -t .

clean:
	rm -f tapoctl tapoctl.tmp

.PHONY: all install test clean FORCE
