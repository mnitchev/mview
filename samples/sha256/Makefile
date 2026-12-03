# -O3 so GCC vectorizes the lane loops. -g so the code is easy to find with a debugger too.
all:
	gcc -O3 -g -pthread sha256.c -o sha256
clean:
	rm -f sha256
