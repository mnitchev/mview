// SHA-256 of many short messages at once, checked against a small rainbow table.
//
// sha256_batch hashes LANES messages side by side: every step of SHA-256 is a loop over the lanes, which GCC
// vectorizes. target_clones builds it three times (AVX-512, AVX2, plain x86-64) and the loader picks the best
// one the CPU has. So the asm view shows zmm registers on an AVX-512 CPU and ymm registers on an AVX2 one.
//
// Worker threads hash a rotating list of candidate passwords and look each digest up in the rainbow table.
// A candidate that is in the table must be found with its own text, any other must not be found. A wrong
// digest either way stops the program. The main thread prints the counts once a second.
//
// Build: make. Run: ./sha256 [threads]

#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// 16 lanes of 32 bits: one zmm register, or two ymm registers.
#define LANES 16
// Messages fit in one 64-byte block: 9 bytes go to the 0x80 marker and the length.
#define MAX_LEN 55

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static const uint32_t H0[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

// Hashes LANES messages of at most MAX_LEN bytes. Arrays are indexed [word][lane], so each loop over the
// lanes reads and writes consecutive memory and turns into vector instructions.
__attribute__((target_clones("avx512f", "avx2", "default")))
void sha256_batch(const char *const msg[LANES], uint8_t out[LANES][32]) {
    uint32_t w[64][LANES];
    uint32_t s[8][LANES]; // a b c d e f g h

    // Padding and the big-endian load are per message, so plain scalar code.
    for (int j = 0; j < LANES; j++) {
        uint8_t block[64] = {0};
        size_t len = strlen(msg[j]);
        memcpy(block, msg[j], len);
        block[len] = 0x80;
        uint64_t bits = (uint64_t)len * 8;
        for (int i = 0; i < 8; i++)
            block[63 - i] = (uint8_t)(bits >> (8 * i));
        for (int t = 0; t < 16; t++)
            w[t][j] = (uint32_t)block[4 * t] << 24 | (uint32_t)block[4 * t + 1] << 16 | (uint32_t)block[4 * t + 2] << 8 | block[4 * t + 3];
    }

    for (int t = 16; t < 64; t++)
        for (int j = 0; j < LANES; j++) {
            uint32_t s0 = ROTR(w[t - 15][j], 7) ^ ROTR(w[t - 15][j], 18) ^ (w[t - 15][j] >> 3);
            uint32_t s1 = ROTR(w[t - 2][j], 17) ^ ROTR(w[t - 2][j], 19) ^ (w[t - 2][j] >> 10);
            w[t][j] = w[t - 16][j] + s0 + w[t - 7][j] + s1;
        }

    for (int i = 0; i < 8; i++)
        for (int j = 0; j < LANES; j++)
            s[i][j] = H0[i];

    for (int t = 0; t < 64; t++)
        for (int j = 0; j < LANES; j++) {
            uint32_t a = s[0][j], b = s[1][j], c = s[2][j], d = s[3][j];
            uint32_t e = s[4][j], f = s[5][j], g = s[6][j], h = s[7][j];
            uint32_t t1 = h + (ROTR(e, 6) ^ ROTR(e, 11) ^ ROTR(e, 25)) + ((e & f) ^ (~e & g)) + K[t] + w[t][j];
            uint32_t t2 = (ROTR(a, 2) ^ ROTR(a, 13) ^ ROTR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            s[7][j] = g;
            s[6][j] = f;
            s[5][j] = e;
            s[4][j] = d + t1;
            s[3][j] = c;
            s[2][j] = b;
            s[1][j] = a;
            s[0][j] = t1 + t2;
        }

    for (int i = 0; i < 8; i++)
        for (int j = 0; j < LANES; j++) {
            uint32_t v = s[i][j] + H0[i];
            out[j][4 * i] = (uint8_t)(v >> 24);
            out[j][4 * i + 1] = (uint8_t)(v >> 16);
            out[j][4 * i + 2] = (uint8_t)(v >> 8);
            out[j][4 * i + 3] = (uint8_t)v;
        }
}

// Known plaintexts and their digests, from `printf '%s' text | sha256sum`.
static struct {
    const char *text;
    const char *hex;
    uint8_t digest[32];
} rainbow[] = {
    {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
    {"password", "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"},
    {"hello world", "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"},
    {"mview", "ddc2a358656b7f3068dc56db08c42294c563b378476fee027ca2fe85d145384f"},
    {"The quick brown fox jumps over the lazy dog", "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"},
};
#define RAINBOW (sizeof rainbow / sizeof rainbow[0])

// What the workers hash: everything in the table, plus decoys that are not. "abd" and "password1" are one
// character away from table entries, so a wrong digest cannot hide behind a lucky near match.
static const char *candidates[] = {
    "", "abc", "password", "hello world", "mview", "The quick brown fox jumps over the lazy dog",
    "abd", "password1", "letmein", "qwerty", "dragon", "123456", "sunshine",
};
#define CANDIDATES (sizeof candidates / sizeof candidates[0])

static const char *lookup(const uint8_t digest[32]) {
    for (size_t i = 0; i < RAINBOW; i++)
        if (memcmp(rainbow[i].digest, digest, 32) == 0)
            return rainbow[i].text;
    return NULL;
}

static const char *in_table(const char *text) {
    for (size_t i = 0; i < RAINBOW; i++)
        if (strcmp(rainbow[i].text, text) == 0)
            return rainbow[i].text;
    return NULL;
}

static void to_hex(const uint8_t digest[32], char hex[65]) {
    for (int i = 0; i < 32; i++)
        sprintf(hex + 2 * i, "%02x", digest[i]);
}

struct worker {
    pthread_t thread;
    int id;
    atomic_ulong hashed;
    atomic_ulong cracked;
};

static void *work(void *arg) {
    struct worker *wk = arg;
    // Each worker starts at a different candidate, so the threads hash different batches.
    for (unsigned long round = wk->id;; round++) {
        const char *batch[LANES];
        uint8_t digests[LANES][32];
        for (int j = 0; j < LANES; j++)
            batch[j] = candidates[(round * LANES + j) % CANDIDATES];

        sha256_batch(batch, digests);

        for (int j = 0; j < LANES; j++) {
            const char *found = lookup(digests[j]);
            const char *expected = in_table(batch[j]);
            if (found != expected) {
                char hex[65];
                to_hex(digests[j], hex);
                fprintf(stderr, "sha256(\"%s\") = %s: rainbow table says %s%s%s, expected %s%s%s\n", batch[j], hex,
                        found ? "\"" : "", found ? found : "no match", found ? "\"" : "",
                        expected ? "\"" : "", expected ? expected : "no match", expected ? "\"" : "");
                exit(1);
            }
            if (found)
                atomic_fetch_add(&wk->cracked, 1);
        }
        atomic_fetch_add(&wk->hashed, LANES);
    }
    return NULL;
}

// The clone target_clones picks: the first one in its list that the CPU supports.
static const char *variant(void) {
    __builtin_cpu_init();
    if (__builtin_cpu_supports("avx512f"))
        return "avx512f (zmm)";
    if (__builtin_cpu_supports("avx2"))
        return "avx2 (ymm)";
    return "default (sse2 xmm)";
}

int main(int argc, char **argv) {
    int threads = argc > 1 ? atoi(argv[1]) : 2;
    if (threads < 1 || threads > 64) {
        fprintf(stderr, "usage: %s [threads, 1-64]\n", argv[0]);
        return 2;
    }

    for (size_t i = 0; i < RAINBOW; i++)
        for (int b = 0; b < 32; b++)
            sscanf(rainbow[i].hex + 2 * b, "%2hhx", &rainbow[i].digest[b]);

    printf("pid %d, %d worker threads, %d lanes per batch, sha256_batch variant: %s\n", getpid(), threads, LANES, variant());

    struct worker *workers = calloc(threads, sizeof *workers);
    for (int i = 0; i < threads; i++) {
        workers[i].id = i;
        pthread_create(&workers[i].thread, NULL, work, &workers[i]);
        char name[16];
        snprintf(name, sizeof name, "sha256-%d", i);
        pthread_setname_np(workers[i].thread, name);
    }

    unsigned long last = 0;
    for (;;) {
        sleep(1);
        unsigned long hashed = 0, cracked = 0;
        for (int i = 0; i < threads; i++) {
            hashed += atomic_load(&workers[i].hashed);
            cracked += atomic_load(&workers[i].cracked);
        }
        printf("%lu hashes (%lu/s), %lu cracked from the rainbow table, all digests correct\n", hashed, hashed - last, cracked);
        fflush(stdout);
        last = hashed;
    }
}
