CC ?= cc
CPPFLAGS += -Isrc -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE
CPPFLAGS += $(shell pkg-config --cflags jansson openssl)
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -Werror
LDLIBS += $(shell pkg-config --libs jansson openssl grpc libprotobuf-c)
STATIC_LIBS = $(shell pkg-config --static --libs jansson openssl grpc libprotobuf-c re2)
CORE = src/config.c src/population.c src/profile.c src/smb.c src/netbios.c src/rpc.c src/http.c src/printer.c src/rdp.c src/packet.c

.PHONY: all static clean
all: build/lbr

build:
	mkdir -p build

build/lbr.pb-c.c build/lbr.pb-c.h: lbr.proto | build
	protoc-c --c_out=build lbr.proto

build/lbr: $(CORE) src/main.c src/log.c src/control.c src/lbr.h build/lbr.pb-c.c build/lbr.pb-c.h | build
	$(CC) $(CPPFLAGS) -Ibuild $(CFLAGS) $(CORE) src/main.c src/log.c src/control.c build/lbr.pb-c.c $(LDFLAGS) $(LDLIBS) -o $@

static: build/lbr-static

build/lbr-static: $(CORE) src/main.c src/log.c src/control.c src/lbr.h build/lbr.pb-c.c build/lbr.pb-c.h | build
	$(CC) $(CPPFLAGS) -Ibuild $(CFLAGS) -static $(CORE) src/main.c src/log.c src/control.c build/lbr.pb-c.c $(LDFLAGS) -Wl,--start-group $(STATIC_LIBS) -lstdc++ -lm -Wl,--end-group -o $@

clean:
	rm -rf build
