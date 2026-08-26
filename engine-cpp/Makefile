CXX ?= g++
CXXFLAGS ?= -O3 -std=c++20 -Wall -Wextra -Werror -Iinclude

BUILD_DIR := build
LIB := $(BUILD_DIR)/libsecvault_core.so
TEST_BIN := $(BUILD_DIR)/test_core
BENCH_BIN := $(BUILD_DIR)/bench_core

.PHONY: all lib test bench clean

all: lib test

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

lib: $(LIB)

$(LIB): src/core.cpp include/secvault_core.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -fPIC -shared src/core.cpp -o $(LIB)

$(TEST_BIN): src/core.cpp tests/test_core.cpp include/secvault_core.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) src/core.cpp tests/test_core.cpp -o $(TEST_BIN)

$(BENCH_BIN): src/core.cpp bench/bench_core.cpp include/secvault_core.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) src/core.cpp bench/bench_core.cpp -o $(BENCH_BIN)

test: $(TEST_BIN)
	./$(TEST_BIN)

bench: $(BENCH_BIN)
	./$(BENCH_BIN)

clean:
	rm -rf $(BUILD_DIR)
