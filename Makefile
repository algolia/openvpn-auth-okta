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

DESTDIR :=
LIB_PREFIX := /usr/lib
PLUGIN_DIR := openvpn/plugins
BUILDDIR := build

GOPLUGIN_LDFLAGS := -ldflags '-s -w -extldflags "-static -O3 -fno-plt -flto=auto"'
GOPLUGIN_FLAGS := -trimpath -buildmode=pie -a $(GOPLUGIN_LDFLAGS)

ifeq ($(UNAME_S),Linux)
PLUGIN_LDFLAGS := -ldflags '-s -w -extldflags -Wl,-soname,openvpn-plugin-auth.so'
else
# MacOs X
PLUGIN_LDFLAGS := -ldflags '-s -w -extldflags -Wl,-install_name,openvpn-plugin-auth.so'
endif
PLUGIN_FLAGS := -trimpath -buildmode=c-shared $(PLUGIN_LDFLAGS)

PKG_SRC := $(shell ls pkg/*/*.go | grep -v "_test.go")
PLUGIN_SRC := $(wildcard cmd/openvpn-plugin/*.go)

.PHONY: all
all: binary plugin

$(BUILDDIR):
	mkdir $(BUILDDIR)

# Build the plugin as a standalone binary
.PHONY: binary
binary: $(BUILDDIR)/auth-validator
$(BUILDDIR)/auth-validator: cmd/auth-validator/main.go $(PKG_SRC) | $(BUILDDIR)
	CGO_ENABLED=$(CGO) go build $(GOPLUGIN_FLAGS) -o $(BUILDDIR)/auth-validator cmd/auth-validator/main.go

# Build the OpenVPN shared-object plugin directly from Go (c-shared)
.PHONY: plugin
plugin: $(BUILDDIR)/auth-validator $(BUILDDIR)/openvpn-plugin-auth.so
$(BUILDDIR)/openvpn-plugin-auth.so: $(PLUGIN_SRC) openvpn-plugin.h | $(BUILDDIR)
	CGO_ENABLED=1 go build $(PLUGIN_FLAGS) -o $(BUILDDIR)/openvpn-plugin-auth.so ./cmd/openvpn-plugin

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
	go test ./... -v -cover -coverprofile=$(BUILDDIR)/cover.out -covermode=atomic -coverpkg=./pkg/...

# Creates the coverage.html
$(BUILDDIR)/coverage.html: $(BUILDDIR)/cover.out
	go tool cover -html=$(BUILDDIR)/cover.out -o $(BUILDDIR)/coverage.html

# Creates the cover-badgeout (needed for README badge link creation)
$(BUILDDIR)/cover-badge.out: $(BUILDDIR)/cover.out
	go tool cover -func=$(BUILDDIR)/cover.out -o=$(BUILDDIR)/cover-badge.out


# You'll need to install golangci-lint
# https://github.com/golangci/golangci-lint#install-golangci-lint
.PHONY: lint
lint: golang-lint

.PHONY: golang-lint
golang-lint:
	golangci-lint run

install: all
	mkdir -p $(DESTDIR)/$(LIB_PREFIX)/$(PLUGIN_DIR)
	mkdir -p $(DESTDIR)/etc/auth-validator/
	mkdir -p $(DESTDIR)/usr/bin
	$(INSTALL) -m755 $(BUILDDIR)/auth-validator $(DESTDIR)/usr/bin/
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
