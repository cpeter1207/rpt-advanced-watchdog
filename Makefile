PYTHON ?= python3
VERSION ?= 0.1.0-alpha1
DIST := rpt-advanced-watchdog-$(VERSION)

.PHONY: all lint test check coverage dist clean
all:

lint:
	ruff check watchdog.py tests
	ruff format --check watchdog.py tests

test:
	$(PYTHON) -B -m unittest discover -s tests -v

check: lint test

coverage:
	mkdir -p build
	$(PYTHON) -m coverage run --branch --include=watchdog.py -m unittest discover -s tests
	$(PYTHON) -m coverage report --fail-under=100
	$(PYTHON) -m coverage json -o build/coverage.json

dist:
	mkdir -p build
	tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
		--transform='s,^,$(DIST)/,' \
		-czf build/$(DIST).tar.gz Makefile watchdog.py README.md COPYING config debian tests

clean:
	rm -rf build .coverage
