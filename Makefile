PYTHON ?= python3
VERSION ?= 0.1.0-alpha3
DIST := rpt-advanced-watchdog-$(VERSION)
DIST_FILES := Makefile watchdog.py pki.py README.md COPYING config/watchdog.json \
	tests/systemd-smoke.sh tests/test_watchdog.py tests/test_pki.py \
	debian/changelog debian/control debian/copyright debian/rules debian/source/format \
	debian/rpt-advanced-watchdog.dirs debian/rpt-advanced-watchdog.docs \
	debian/rpt-advanced-watchdog.install debian/rpt-advanced-watchdog.service debian/rpt-advanced-watchdog.timer \
	debian/rpt-advanced-watchdog-renew.service debian/rpt-advanced-watchdog-renew.timer

.PHONY: all lint test check coverage dist clean
all:

lint:
	ruff check watchdog.py pki.py tests
	ruff format --check watchdog.py pki.py tests
	shellcheck tests/systemd-smoke.sh

test:
	$(PYTHON) -B -m unittest discover -s tests -v

check: lint test

coverage:
	mkdir -p build
	$(PYTHON) -m coverage run --branch --include=watchdog.py,pki.py -m unittest discover -s tests
	$(PYTHON) -m coverage report --fail-under=100
	$(PYTHON) -m coverage json -o build/coverage.json

dist:
	mkdir -p build
	tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
		--transform='s,^,$(DIST)/,' \
		-czf build/$(DIST).tar.gz $(DIST_FILES)

clean:
	rm -rf build .coverage
