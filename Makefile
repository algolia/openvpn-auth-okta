SHELL := bash
.ONESHELL:
.SHELLFLAGS := -eu -o pipefail -c
MAKEFLAGS += --warn-undefined-variables
MAKEFLAGS += --no-builtin-rules
UNAME_S := $(shell uname -s)
OSDESC := $(shell [ -f /etc/os-release ] && . /etc/os-release && echo $$ID)
ifeq ($(OSDESC),raspbian)
CGO := 1
else
CGO := 0
endif

INSTALL := install
CC := gcc
INC := -I. -I./build

SEC_CFLAGS := -D_FORTIFY_SOURCE=2 -fstack-protector-strong -D_GLIBCXX_ASSERTIONS -Wformat -Wformat-security -Werror=format-security
CFLAGS := -fPIC $(INC) -O3 -D_XOPEN_SOURCE=700 $(SEC_CFLAGS) -fomit-frame-pointer
LDFLAGS := -shared -fPIC -Wl,-O3 -Wl,--strip-all -Wl,--as-needed

DESTDIR :=
LIB_PREFIX := /usr/lib
PLUGIN_DIR := openvpn/plugins
BUILDDIR := build

GOPLUGIN_LDFLAGS := -ldflags '-s -w -extldflags "-static -O3 -fno-plt -flto=auto"'
GOPLUGIN_FLAGS := -trimpath -buildmode=pie -a $(GOPLUGIN_LDFLAGS)

ifeq ($(UNAME_S),Linux)
LIBOKTA_LDFLAGS := -ldflags '-s -w -extldflags -Wl,-soname,libauth-validator.so'
CPLUGIN_LDFLAGS := $(LDFLAGS) -Wl,-soname,openvpn-plugin-auth.so
else
# MacOs X
LIBOKTA_LDFLAGS := -ldflags '-s -w -extldflags -Wl,-install_name,libauth-validator.so'
CPLUGIN_LDFLAGS := $(LDFLAGS) -Wl,-install_name,openvpn-plugin-auth.so
endif
LIBOKTA_FLAGS := -trimpath -buildmode=c-shared $(LIBOKTA_LDFLAGS)

PKG_SRC := $(shell ls pkg/*/*.go | grep -v "_test.go")
PLUGIN_DEPS := $(BUILDDIR)/libauth-validator.so $(BUILDDIR)/openvpn-plugin-auth.o openvpn-plugin.h

.PHONY: all
all: binary plugin

$(BUILDDIR):
	mkdir $(BUILDDIR)

$(BUILDDIR)/%.o: %.c | $(BUILDDIR)
	$(CC) $(CFLAGS) -c $< -o $@

# Build the plugin as a standalone binary
.PHONY: binary
binary: $(BUILDDIR)/auth-validator
$(BUILDDIR)/auth-validator: cmd/auth-validator/main.go $(PKG_SRC) | $(BUILDDIR)
	CGO_ENABLED=$(CGO) go build $(GOPLUGIN_FLAGS) -o $(BUILDDIR)/auth-validator cmd/auth-validator/main.go

# Build the openvpn-plugin-auth plugin (linked against the Go c-shared lib)
$(BUILDDIR)/openvpn-plugin-auth.so: $(PLUGIN_DEPS)
	$(CC) $(CPLUGIN_LDFLAGS) -o $(BUILDDIR)/openvpn-plugin-auth.so $(BUILDDIR)/openvpn-plugin-auth.o

# Build the auth-validator shared lib (Golang c-shared)
$(BUILDDIR)/libauth-validator.so: lib/libauth-validator.go $(PKG_SRC) | $(BUILDDIR)
	go build $(LIBOKTA_FLAGS) -o $(BUILDDIR)/libauth-validator.so lib/libauth-validator.go

# Build all shared libraries
.PHONY: plugin
plugin: $(BUILDDIR)/libauth-validator.so $(BUILDDIR)/openvpn-plugin-auth.so

.PHONY: test
test: $(BUILDDIR)/cover.out

.PHONY: coverage
coverage: $(BUILDDIR)/coverage.html

# Run gobadge to update the README coverage badge after golang tests
.PHONY: badge
badge: $(BUILDDIR)/cover-badge.out
	if [ ! -f /tmp/gobadge ]; then \
		curl -sf https://gobinaries.com/github.com/AlexBeauchemin/gobadge@v0.3.0 | PREFIX=/tmp sh; \
	fi
	/tmp/gobadge -filename=$(BUILDDIR)/cover-badge.out

# Run tests that generates the cover.out
$(BUILDDIR)/cover.out: | $(BUILDDIR)
	# Ensure tests wont fail because of crappy permissions
	chmod -R g-w,o-w testing/fixtures
	go test ./pkg/... -v -cover -coverprofile=$(BUILDDIR)/cover.out -covermode=atomic -coverpkg=./pkg/...

# Creates the coverage.html
$(BUILDDIR)/coverage.html: $(BUILDDIR)/cover.out
	go tool cover -html=$(BUILDDIR)/cover.out -o $(BUILDDIR)/coverage.html

# Creates the cover-badgeout (needed for README badge link creation)
$(BUILDDIR)/cover-badge.out: $(BUILDDIR)/cover.out
	go tool cover -func=$(BUILDDIR)/cover.out -o=$(BUILDDIR)/cover-badge.out


# You'll need to install golangci-lint and cppcheck
# see https://github.com/danmar/cppcheck#packages
# https://github.com/golangci/golangci-lint#install-golangci-lint
.PHONY: lint
lint: golang-lint cpp-lint gcc-analyzer

.PHONY: golang-lint
golang-lint:
	golangci-lint run

.PHONY: cpp-lint
cpp-lint: $(BUILDDIR)/libauth-validator.so
	cppcheck $(INC) --enable=all --disable=missingInclude --check-level=exhaustive --inline-suppr *.c

.PHONY: gcc-analyzer
gcc-analyzer: $(BUILDDIR)/libauth-validator.so
	$(CC) $(CFLAGS) -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wformat=2 -fanalyzer -Werror -c openvpn-plugin-auth.c -o $(BUILDDIR)/openvpn-plugin-auth.analyzer.o

install: all
	mkdir -p $(DESTDIR)/$(LIB_PREFIX)/$(PLUGIN_DIR)
	mkdir -p $(DESTDIR)/etc/auth-validator/
	mkdir -p $(DESTDIR)/usr/include
	mkdir -p $(DESTDIR)/usr/bin
	$(INSTALL) -m755 $(BUILDDIR)/auth-validator $(DESTDIR)/usr/bin/
	$(INSTALL) -m644 $(BUILDDIR)/libauth-validator.so $(DESTDIR)/$(LIB_PREFIX)/
	$(INSTALL) -m644 $(BUILDDIR)/libauth-validator.h $(DESTDIR)/usr/include/
	$(INSTALL) -m644 $(BUILDDIR)/openvpn-plugin-auth.so $(DESTDIR)/$(LIB_PREFIX)/$(PLUGIN_DIR)/
	if [ ! -f $(DESTDIR)/etc/auth-validator/pinset.cfg ]; then \
		$(INSTALL) -m644 config/pinset.cfg $(DESTDIR)/etc/auth-validator/pinset.cfg; \
	fi
	if [ ! -f $(DESTDIR)/etc/auth-validator/api.ini ]; then \
		$(INSTALL) -m640 config/api.ini.inc $(DESTDIR)/etc/auth-validator/api.ini; \
	fi

.PHONY: clean
clean:
	rm -Rf $(BUILDDIR)
	rm -f testing/fixtures/validator/valid_control_file
	rm -f testing/fixtures/validator/invalid_control_file
	rm -f testing/fixtures/validator/control_file
