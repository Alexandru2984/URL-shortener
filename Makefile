CC ?= gcc

CPPFLAGS := -I./src -D_DEFAULT_SOURCE -D_POSIX_C_SOURCE=200809L -D_FORTIFY_SOURCE=3
CFLAGS := -std=c17 -O2 -g -Wall -Wextra -Werror -Wconversion -Wshadow -Wformat=2 \
          -Wstrict-prototypes -Werror=implicit-function-declaration -fstack-protector-strong -fPIE
LDFLAGS := -pie -Wl,-z,relro,-z,now
LDLIBS := -lmicrohttpd -lsqlite3 -lcjson -lcrypto -lz -lm -pthread
DEPFLAGS := -MMD -MP

SRC_DIR := src
BIN_DIR := bin
TEST_DIR := tests
BUILD_DIR := build

# Everything under web/ is compiled into the binary as src/web_assets.c.
WEB_FILES := $(sort $(wildcard web/*.svg web/pages/* web/css/* web/js/* web/fonts/*))
WEB_ASSETS := $(SRC_DIR)/web_assets.c
EMBED := $(BUILD_DIR)/embed

SRCS := $(sort $(wildcard $(SRC_DIR)/*.c) $(WEB_ASSETS))
OBJS := $(SRCS:.c=.o)
LIB_OBJS := $(filter-out $(SRC_DIR)/main.o,$(OBJS))
TARGET := $(BIN_DIR)/shortener
CLI_TARGET := $(BIN_DIR)/shortener-cli

TESTS := $(patsubst $(TEST_DIR)/%.c,$(BUILD_DIR)/%,$(wildcard $(TEST_DIR)/test_*.c))

SANITIZE_FLAGS := -std=c17 -O1 -g3 -Wall -Wextra -Werror -fno-omit-frame-pointer -fsanitize=address,undefined \
                  -fno-sanitize-recover=undefined
SANITIZE_TARGET := $(BIN_DIR)/shortener-asan
SANITIZE_OBJS := $(SRCS:$(SRC_DIR)/%.c=$(BUILD_DIR)/asan/%.o)
SANITIZE_TESTS := $(TESTS:$(BUILD_DIR)/%=$(BUILD_DIR)/asan/%)

.PHONY: all clean run test check lint sanitize test-sanitize test-browser fuzz

all: $(TARGET) $(CLI_TARGET)

$(TARGET): $(OBJS) | $(BIN_DIR)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(CLI_TARGET): tools/shortener_cli.c | $(BIN_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< -lcjson

$(EMBED): tools/embed.c | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $<

$(WEB_ASSETS): $(EMBED) $(WEB_FILES)
	$(EMBED) web $@ $(WEB_FILES)

$(SRC_DIR)/%.o: $(SRC_DIR)/%.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(DEPFLAGS) -c $< -o $@

$(BIN_DIR) $(BUILD_DIR) $(BUILD_DIR)/asan:
	mkdir -p $@

$(BUILD_DIR)/test_%: $(TEST_DIR)/test_%.c $(LIB_OBJS) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: $(TESTS)
	@set -e; for test in $(TESTS); do $$test; done

lint:
	cppcheck --enable=warning,style,performance,portability --std=c11 --error-exitcode=1 \
		--inline-suppr --suppress=missingIncludeSystem --suppress='*:$(WEB_ASSETS)' \
		--check-level=exhaustive -j 4 -I$(SRC_DIR) $(SRC_DIR) tools

check: test lint

$(BUILD_DIR)/asan/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)/asan
	$(CC) $(CPPFLAGS) $(SANITIZE_FLAGS) $(DEPFLAGS) -c $< -o $@

$(SANITIZE_TARGET): $(SANITIZE_OBJS) | $(BIN_DIR)
	$(CC) $(SANITIZE_FLAGS) -o $@ $^ $(LDLIBS)

$(BUILD_DIR)/asan/test_%: $(TEST_DIR)/test_%.c $(filter-out $(BUILD_DIR)/asan/main.o,$(SANITIZE_OBJS)) | $(BUILD_DIR)/asan
	$(CC) $(CPPFLAGS) $(SANITIZE_FLAGS) -o $@ $^ $(LDLIBS)

sanitize: $(SANITIZE_TARGET)

test-sanitize: $(SANITIZE_TESTS)
	@set -e; for test in $(SANITIZE_TESTS); do $$test; done

# Needs clang with libFuzzer. New inputs are kept in build/fuzz/corpus between runs.
FUZZ_CC ?= clang
FUZZ_SECONDS ?= 60
FUZZ_FLAGS := -std=c17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined
FUZZ_OBJS := $(patsubst $(SRC_DIR)/%.c,$(BUILD_DIR)/fuzz/%.o,$(filter-out $(SRC_DIR)/main.c,$(SRCS)))

$(BUILD_DIR)/fuzz $(BUILD_DIR)/fuzz/corpus:
	mkdir -p $@

$(BUILD_DIR)/fuzz/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)/fuzz
	$(FUZZ_CC) $(CPPFLAGS) $(FUZZ_FLAGS) -fsanitize=fuzzer-no-link $(DEPFLAGS) -c $< -o $@

$(BUILD_DIR)/fuzz/inputs: $(TEST_DIR)/fuzz_inputs.c $(FUZZ_OBJS)
	$(FUZZ_CC) $(CPPFLAGS) $(FUZZ_FLAGS) -fsanitize=fuzzer -o $@ $^ $(LDLIBS)

fuzz: $(BUILD_DIR)/fuzz/inputs | $(BUILD_DIR)/fuzz/corpus
	$< -max_total_time=$(FUZZ_SECONDS) -max_len=2600 -timeout=10 -print_final_stats=1 \
		-artifact_prefix=$(BUILD_DIR)/fuzz/ $(BUILD_DIR)/fuzz/corpus $(TEST_DIR)/fuzz_corpus

# Needs Node.js and Chrome. Set CHROME to the path of another Chromium-based browser.
test-browser: $(TARGET)
	npm --prefix tests/browser ci --ignore-scripts --no-audit --no-fund
	npm --prefix tests/browser test

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(SRC_DIR)/*.o $(SRC_DIR)/*.d $(WEB_ASSETS) $(TARGET) $(CLI_TARGET) $(SANITIZE_TARGET)
	rm -rf $(BUILD_DIR)

-include $(OBJS:.o=.d) $(SANITIZE_OBJS:.o=.d) $(FUZZ_OBJS:.o=.d)
