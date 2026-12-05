CC ?= gcc
PKG_CONFIG ?= pkg-config

WARN_FLAGS := -std=c23 -Wall -Wextra -pedantic -pedantic-errors -Werror \
              -Wshadow -Wconversion -Wsign-conversion -Wformat=2 \
              -Wnull-dereference -Wstrict-prototypes -Wvla -fno-strict-aliasing

PEDANTIC_ONLY_FLAGS := -std=c23 -Wall -Wextra -pedantic -Werror

UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

HARDEN_CFLAGS := -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE
HARDEN_LDFLAGS := -pie -Wl,-z,relro,-z,now,-z,noexecstack

ifeq ($(UNAME_S),Linux)
  HARDEN_CFLAGS += -fstack-clash-protection
  ifeq ($(UNAME_M),x86_64)
    HARDEN_CFLAGS += -fcf-protection=full
  endif
endif

OPENSSL_CFLAGS := $(shell $(PKG_CONFIG) --cflags libcrypto 2>/dev/null)
OPENSSL_LIBS   := $(shell $(PKG_CONFIG) --libs libcrypto 2>/dev/null || echo -lcrypto)

LIBCRYPTO_STATIC ?= /usr/lib/x86_64-linux-gnu/libcrypto.a
LIBZ_STATIC      ?= /usr/lib/x86_64-linux-gnu/libz.a
LIBZSTD_STATIC   ?= /usr/lib/x86_64-linux-gnu/libzstd.a

CFLAGS_BASE := -Iinclude $(WARN_FLAGS) $(OPENSSL_CFLAGS)
CFLAGS_REL  := $(CFLAGS_BASE) $(HARDEN_CFLAGS)
CFLAGS_ASAN := $(CFLAGS_BASE) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer

CORE_SRCS := \
	src/common.c \
	src/buffer.c \
	src/base64.c \
	src/blake3.c \
	src/crypto.c \
	src/replay.c \
	src/protocol.c \
	src/json.c \
	src/config.c \
	src/log.c

SERVER_SRCS := \
	$(CORE_SRCS) \
	src/dns.c \
	src/tcp_relay.c \
	src/udp_relay.c \
	src/server.c \
	src/main.c

TEST_SRCS := \
	tests/test_crypto.c \
	tests/test_protocol.c \
	tests/test_config.c

CLIENT_SRCS := \
	$(CORE_SRCS) \
	src/client_config.c \
	src/utun_macos.c \
	src/tun_stack.c \
	src/client_engine.c \
	src/client_main.c

MACOS_CC ?= /usr/bin/clang
MACOS_CFLAGS_BASE := -Iinclude $(WARN_FLAGS)
MACOS_CFLAGS_REL  := $(MACOS_CFLAGS_BASE) -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2
MACOS_CFLAGS_ASAN := $(MACOS_CFLAGS_BASE) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer

BUILD_DIR := build
DIST_DIR  := dist

.PHONY: all release release-static-ssl check-pedantic test-asan test-integration clean debian13-dist \
        macos-check-pedantic macos-client macos-universal macos-test

all: release release-static-ssl

check-pedantic:
	@for f in $(SERVER_SRCS) $(TEST_SRCS); do \
		echo "CC [strict-c23] $$f"; \
		$(CC) -Iinclude $(PEDANTIC_ONLY_FLAGS) $(OPENSSL_CFLAGS) -fsyntax-only "$$f" || exit 1; \
	done

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

release: $(BUILD_DIR)/ss2022-server

$(BUILD_DIR)/ss2022-server: $(SERVER_SRCS) | $(BUILD_DIR)
	$(CC) $(CFLAGS_REL) $(SERVER_SRCS) -o $@ $(HARDEN_LDFLAGS) $(OPENSSL_LIBS) -lpthread

release-static-ssl: $(BUILD_DIR)/ss2022-server-static-ssl

$(BUILD_DIR)/ss2022-server-static-ssl: $(SERVER_SRCS) | $(BUILD_DIR)
	@test -f "$(LIBCRYPTO_STATIC)" || { echo "Missing $(LIBCRYPTO_STATIC)"; exit 1; }
	$(CC) $(CFLAGS_REL) $(SERVER_SRCS) -o $@ $(HARDEN_LDFLAGS) \
		-Wl,--start-group $(LIBCRYPTO_STATIC) $(LIBZ_STATIC) $(LIBZSTD_STATIC) -Wl,--end-group -ldl -lpthread

$(BUILD_DIR)/ss2022-server-asan: $(SERVER_SRCS) | $(BUILD_DIR)
	$(CC) $(CFLAGS_ASAN) $(SERVER_SRCS) -o $@ $(OPENSSL_LIBS) -lpthread

test-asan: $(BUILD_DIR)/ss2022-server-asan | $(BUILD_DIR)
	$(CC) $(CFLAGS_ASAN) $(CORE_SRCS) tests/test_crypto.c -o $(BUILD_DIR)/test_crypto $(OPENSSL_LIBS)
	$(CC) $(CFLAGS_ASAN) $(CORE_SRCS) tests/test_protocol.c -o $(BUILD_DIR)/test_protocol $(OPENSSL_LIBS)
	$(CC) $(CFLAGS_ASAN) $(CORE_SRCS) tests/test_config.c -o $(BUILD_DIR)/test_config $(OPENSSL_LIBS)
	./$(BUILD_DIR)/test_crypto
	./$(BUILD_DIR)/test_protocol
	./$(BUILD_DIR)/test_config
	python3 tests/integration_test.py ./$(BUILD_DIR)/ss2022-server-asan

test-integration: release release-static-ssl
	python3 tests/integration_test.py ./$(BUILD_DIR)/ss2022-server
	python3 tests/integration_test.py ./$(BUILD_DIR)/ss2022-server-static-ssl

debian13-dist:
	@mkdir -p $(DIST_DIR)
	docker build --platform linux/amd64 -f Dockerfile.debian13 --target export --output type=local,dest=$(DIST_DIR) .

macos-check-pedantic:
	@for f in $(CLIENT_SRCS) $(TEST_SRCS) tests/test_tun_stack.c tests/test_macos_e2e.c; do \
		echo "CC [macos strict-c23] $$f"; \
		$(MACOS_CC) -Iinclude $(PEDANTIC_ONLY_FLAGS) -fsyntax-only "$$f" || exit 1; \
	done

macos-client: | $(BUILD_DIR)
	@mkdir -p $(DIST_DIR)
	$(MACOS_CC) $(MACOS_CFLAGS_REL) -arch arm64 $(CLIENT_SRCS) -o $(BUILD_DIR)/ss2022-client-arm64
	strip -x $(BUILD_DIR)/ss2022-client-arm64
	cp $(BUILD_DIR)/ss2022-client-arm64 $(DIST_DIR)/ss2022-client-macos-arm64

macos-universal: | $(BUILD_DIR)
	@mkdir -p $(DIST_DIR)
	$(MACOS_CC) $(MACOS_CFLAGS_REL) -arch arm64 $(CLIENT_SRCS) -o $(BUILD_DIR)/ss2022-client-arm64
	$(MACOS_CC) $(MACOS_CFLAGS_REL) -arch x86_64 $(CLIENT_SRCS) -o $(BUILD_DIR)/ss2022-client-x86_64
	lipo -create -output $(BUILD_DIR)/ss2022-client-universal $(BUILD_DIR)/ss2022-client-arm64 $(BUILD_DIR)/ss2022-client-x86_64
	strip -x $(BUILD_DIR)/ss2022-client-arm64 $(BUILD_DIR)/ss2022-client-universal
	cp $(BUILD_DIR)/ss2022-client-arm64 $(DIST_DIR)/ss2022-client-macos-arm64
	cp $(BUILD_DIR)/ss2022-client-universal $(DIST_DIR)/ss2022-client-macos-universal
	cp configs/client.macos.example.json $(DIST_DIR)/client.macos.example.json

macos-test: macos-check-pedantic macos-universal | $(BUILD_DIR)
	$(MACOS_CC) $(MACOS_CFLAGS_ASAN) $(CORE_SRCS) tests/test_crypto.c -o $(BUILD_DIR)/test_crypto_macos
	$(MACOS_CC) $(MACOS_CFLAGS_ASAN) $(CORE_SRCS) tests/test_protocol.c -o $(BUILD_DIR)/test_protocol_macos
	$(MACOS_CC) $(MACOS_CFLAGS_ASAN) $(CORE_SRCS) tests/test_config.c -o $(BUILD_DIR)/test_config_macos
	$(MACOS_CC) $(MACOS_CFLAGS_ASAN) $(CORE_SRCS) src/client_config.c src/utun_macos.c src/tun_stack.c tests/test_tun_stack.c -o $(BUILD_DIR)/test_tun_stack_macos
	$(MACOS_CC) $(MACOS_CFLAGS_ASAN) $(CLIENT_SRCS) -o $(BUILD_DIR)/ss2022-client-asan
	$(MACOS_CC) $(MACOS_CFLAGS_REL) $(CORE_SRCS) src/tun_stack.c tests/test_macos_e2e.c -o $(BUILD_DIR)/test_macos_e2e -lpthread
	./$(BUILD_DIR)/test_crypto_macos
	./$(BUILD_DIR)/test_protocol_macos
	./$(BUILD_DIR)/test_config_macos
	./$(BUILD_DIR)/test_tun_stack_macos
	./$(BUILD_DIR)/test_macos_e2e ./$(BUILD_DIR)/ss2022-client-asan
	./$(BUILD_DIR)/test_macos_e2e ./$(DIST_DIR)/ss2022-client-macos-arm64
	./$(BUILD_DIR)/test_macos_e2e ./$(DIST_DIR)/ss2022-client-macos-universal

clean:
	rm -rf $(BUILD_DIR)
