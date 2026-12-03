#!/bin/bash
# Records docs/demo.cast (asciinema) of a scripted mview session and renders docs/demo.gif with agg.
# Run from the repo root: ./dev.sh bash scripts/record-demo.sh
set -e
apt-get update -qq >/dev/null
apt-get install -y -qq asciinema tmux fonts-dejavu-core >/dev/null 2>&1
curl -sSL -o /usr/local/bin/agg https://github.com/asciinema/agg/releases/download/v1.5.0/agg-aarch64-unknown-linux-gnu
chmod +x /usr/local/bin/agg
cargo build -q --release

# Demo target: rewrites a counter on its stack (so bytes flash) and spins in its own code (so PC is there).
cat > /tmp/demo.c <<'EOF'
#include <stdio.h>

static void spin(void) {
    for (volatile long i = 0; i < 120000000; i++) {}
}

int main(void) {
    char banner[] = "mview demo: watch this stack";
    char counter[32];
    for (unsigned n = 0;; n++) {
        snprintf(counter, sizeof counter, "tick %06u", n);
        spin();
    }
}
EOF
gcc -O0 /tmp/demo.c -o /tmp/demo
/tmp/demo &
PID=$!
sleep 1

mkdir -p docs
echo 'set -g status off' > /tmp/tmux.conf
# 130 columns: the region sidebar only shows from ~119.
tmux -f /tmp/tmux.conf new-session -d -s demo -x 130 -y 30 \
  "asciinema rec -q --overwrite -i 2 -c 'target/release/mview -p $PID' docs/demo.cast"

k() { tmux send-keys -t demo "$@"; }
typed() { local s="$1"; for ((i = 0; i < ${#s}; i++)); do tmux send-keys -t demo -l "${s:i:1}"; sleep 0.2; done; }

sleep 4                                   # stack: SP marker, counter flashing
k j; sleep 0.5; k j; sleep 0.5; k k; sleep 0.5; k k; sleep 2
k p; sleep 3                              # disassembly at PC
k j; sleep 0.5; k j; sleep 0.5; k j; sleep 1
k C-d; sleep 1.5; k C-u; sleep 2
k Space; sleep 2.5; k Space; sleep 1.5    # pause / resume
k /; typed "ldr sp"; sleep 1.5            # fuzzy search, live
k Enter; sleep 0.5; k n; sleep 1.5; k n; sleep 1.5; k N; sleep 1.5; k Escape; sleep 1
k l; sleep 1.5                            # next section: .fini
typed "8j"; sleep 3                       # count prefix, into .rodata strings
k Tab; sleep 1; k s; sleep 1.5            # hex view at SP
k /; typed "tick"; sleep 2; k Enter; sleep 2; k Escape; sleep 1.5
k q; sleep 1.5

kill $PID
agg --theme monokai --font-size 15 --idle-time-limit 2 --last-frame-duration 2 docs/demo.cast docs/demo.gif
ls -la docs
