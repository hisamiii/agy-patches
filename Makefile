CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -fPIC -shared
LDFLAGS ?= -ldl -lpthread
TARGET := libagy_slim.so
PREFIX ?= $(HOME)/.local

all: $(TARGET)

$(TARGET): agy_slim.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# Atomic install: write a temp file in the same directory, then rename over the old one.
# Running agy processes keep their mapped (now unlinked) inode and never SIGBUS.
install: $(TARGET)
	install -d $(PREFIX)/lib
	install -m 755 $(TARGET) $(PREFIX)/lib/.$(TARGET).tmp.$$$$ && mv -f $(PREFIX)/lib/.$(TARGET).tmp.$$$$ $(PREFIX)/lib/$(TARGET)

check: install
	python3 check.py

pre-relocate:
	python3 pre_relocate.py $(PREFIX)/bin/agy $(PREFIX)/bin/agy-fixed.new && mv -f $(PREFIX)/bin/agy-fixed.new $(PREFIX)/bin/agy-fixed

bench: install
	python3 bench.py

ssd-bench:
	python3 ssd_bench.py --tmpdir $(HOME)/.cache/agy-ssd-bench

bench-fixed: install pre-relocate
	AGY_BIN=$(PREFIX)/bin/agy-fixed python3 check.py
	python3 bench.py --slim-bin $(PREFIX)/bin/agy-fixed

clean:
	rm -f $(TARGET)

.PHONY: all install check pre-relocate bench bench-fixed ssd-bench clean
