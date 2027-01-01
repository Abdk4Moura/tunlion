greet: greet.c
	cc -O2 -Wall -o greet greet.c

test: greet
	@./test.sh

# A long run, one line a second (the agent is cut off during it).
soak: greet
	@i=1; while [ $$i -le 300 ]; do ./greet soak >/dev/null && echo "soak round $$i ok"; i=$$((i+1)); sleep 1; done

.PHONY: test soak
