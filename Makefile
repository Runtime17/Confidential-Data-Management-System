CXX := g++
CXXFLAGS := -std=c++17 -O2 -Wall -Wextra
# Try pkg-config for libpqxx flags (falls back to -lpqxx -lpq)
PQXX_LIBS := $(shell pkg-config --libs libpqxx 2>/dev/null || echo "-lpqxx -lpq")
PQXX_CFLAGS := $(shell pkg-config --cflags libpqxx 2>/dev/null)
OPENSSL_LIBS := -lcrypto

SRC := $(wildcard src/*.cpp)
BIN := bin/enc_demo

all: $(BIN)

$(BIN): $(SRC) | bin
	$(CXX) $(CXXFLAGS) $(PQXX_CFLAGS) -Isrc $(SRC) -o $(BIN) $(PQXX_LIBS) $(OPENSSL_LIBS)

bin:
	mkdir -p bin

clean:
	rm -rf bin build
