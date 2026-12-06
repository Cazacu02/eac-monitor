# EAC Monitor: developer tasks. Run `make help` to list them.
PY         ?= python3
SHELLCHECK ?= shellcheck
PY_FILES   := src/eac-monitor src/eac-snapshot tests/test_monitor.py tests/test_snapshot.py \
	          tests/e2e/run_e2e.py tests/e2e/fake_eac.py tools/make-samples.py
SH_FILES   := install.sh src/eac-monitor-notify src/eac-monitor-uninstall tools/build-installer.sh

.PHONY: help all lint test dist samples e2e install uninstall clean

help:
	@echo "make lint        pyflakes + bash -n + shellcheck"
	@echo "make test        unit tests (no root, no auditd needed)"
	@echo "make dist        build dist/eac-monitor-install.sh and its .sha256"
	@echo "make samples     regenerate docs/sample-*.txt"
	@echo "sudo make e2e    end-to-end test: real auditd + fake EAC (use a throwaway VM)"
	@echo "sudo make install | uninstall"
	@echo "make clean"

all: lint test dist

lint:
	$(PY) -m pyflakes $(PY_FILES)
	@for f in $(SH_FILES); do bash -n "$$f" || exit 1; done
	LC_ALL=C.UTF-8 $(SHELLCHECK) $(SH_FILES)

test:
	$(PY) -m unittest discover -s tests -v

dist:
	tools/build-installer.sh
	bash -n dist/eac-monitor-install.sh
	LC_ALL=C.UTF-8 $(SHELLCHECK) dist/eac-monitor-install.sh

samples:
	$(PY) tools/make-samples.py

e2e:
	$(PY) tests/e2e/run_e2e.py
	TAMPER=1 $(PY) tests/e2e/run_e2e.py

install:
	./install.sh

uninstall:
	/usr/local/sbin/eac-monitor-uninstall

clean:
	rm -rf dist src/__pycache__ tests/__pycache__ tests/e2e/__pycache__ tools/__pycache__
