# Maven generates JNI headers with javac -h on Java 8 and later.
BUILD_DIR := ../../../target
BRIDGE := $(BUILD_DIR)/classes/libbridge.so
JNI := $(BUILD_DIR)/jni
SODIUM_CFLAGS ?= $(shell pkg-config --cflags libsodium)
SODIUM_LIBS ?= $(shell pkg-config --libs libsodium)

.PHONY: all clean
all: $(BRIDGE)

$(BRIDGE): net_openhft_chronicle_salt_Bridge.c $(JNI)/net_openhft_chronicle_salt_Bridge.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -O3 -Wall -std=c99 -shared -fPIC -I"$(JAVA_HOME)/include" -I"$(JAVA_HOME)/include/linux" -I"$(JNI)" $(SODIUM_CFLAGS) $< $(LDFLAGS) $(SODIUM_LIBS) -o "$@"

clean:
	$(RM) "$(BRIDGE)"
