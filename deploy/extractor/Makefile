CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra
LDLIBS += -lpcap -lm

.PHONY: all clean
all: flow_extractor

flow_extractor: flow_extractor.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(LDFLAGS) $(LDLIBS) -o $@

clean:
	rm -f flow_extractor
