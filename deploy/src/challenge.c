#include "common.h"

enum { MAX_NOTES = 160, WIRE_SIZE = 12, PAGE_SIZE = 4096 };
enum { SET, ADD, XOR, ROL, SAVE, LOAD, JZ, JNZ, MUL, END };
typedef struct { uint8_t opcode, reserved; uint16_t argument; uint64_t immediate; } Note;
typedef uint64_t (*Performance)(uint64_t *);
static uint16_t u16(const unsigned char *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint64_t u64(const unsigned char *p) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; i++) v |= (uint64_t)p[i] << (i * 8);
    return v;
}
static size_t native_size(const Note *n) {
    switch (n->opcode) {
        case SET: return 10;
        case ADD: case XOR: return 13;
        case MUL: return 14;
        case ROL: case SAVE: case LOAD: return 4;
        case JZ: case JNZ: return 5;
        case END: return 1;
    }
    return 0;
}
static int verify(Note *notes, const unsigned char *raw, size_t count) {
    for (size_t i = 0; i < count; i++) {
        const unsigned char *p = raw + i * WIRE_SIZE;
        Note *n = &notes[i];
        n->opcode = p[0]; n->reserved = p[1];
        n->argument = u16(p + 2); n->immediate = u64(p + 4);
        if (n->reserved || n->opcode > END) return 0;
        switch (n->opcode) {
            case SET: case ADD: case XOR: case MUL:
                if (n->argument) return 0;
                break;
            case ROL:
                if (n->argument || n->immediate > 63) return 0;
                break;
            case SAVE: case LOAD:
                if (n->argument >= 8 || n->immediate) return 0;
                break;
            case JZ: case JNZ:
                if (n->argument <= i || n->argument > count || n->immediate) return 0;
                break;
            case END:
                if (n->argument || n->immediate) return 0;
                break;
        }
    }
    return 1;
}
static void emit64(unsigned char *dst, uint64_t v) {
    for (unsigned i = 0; i < 8; i++) dst[i] = (unsigned char)(v >> (i * 8));
}
static size_t compile(unsigned char *code, const Note *notes, size_t count) {
    size_t offsets[MAX_NOTES + 1];
    size_t size = 2;
    for (size_t i = 0; i < count; i++) {
        offsets[i] = size;
        size += native_size(&notes[i]);
    }
    offsets[count] = size;
    code[0] = 0x31; code[1] = 0xc0;
    for (size_t i = 0; i < count; i++) {
        const Note *n = &notes[i];
        unsigned char *p = code + offsets[i];
        switch (n->opcode) {
            case SET:
                p[0] = 0x48; p[1] = 0xb8; emit64(p + 2, n->immediate);
                break;
            case ADD: case XOR: case MUL:
                p[0] = 0x49; p[1] = 0xbb; emit64(p + 2, n->immediate);
                if (n->opcode == MUL) {
                    p[10] = 0x49; p[11] = 0x0f; p[12] = 0xaf; p[13] = 0xc3;
                } else {
                    p[10] = 0x4c; p[11] = n->opcode == ADD ? 0x01 : 0x31; p[12] = 0xd8;
                }
                break;
            case ROL:
                p[0] = 0x48; p[1] = 0xc1; p[2] = 0xc0; p[3] = (unsigned char)n->immediate;
                break;
            case SAVE: case LOAD:
                p[0] = 0x48; p[1] = n->opcode == SAVE ? 0x89 : 0x8b;
                p[2] = 0x47; p[3] = (unsigned char)(n->argument * 8);
                break;
            case JZ: case JNZ: {
                p[0] = 0x48; p[1] = 0x85; p[2] = 0xc0;
                p[3] = n->opcode == JZ ? 0x74 : 0x75;
                ptrdiff_t distance = (ptrdiff_t)offsets[n->argument] - (ptrdiff_t)(offsets[i] + 5);
                p[4] = (unsigned char)distance;
                break;
            }
            case END: p[0] = 0xc3; break;
        }
    }
    code[size++] = 0xc3;
    return size;
}
static void help(void) {
    puts("load HEX : submit one score, at most 160 notes");
    puts("Each note: opcode:u8 reserved:u8 argument:u16 immediate:u64, little endian.");
    puts("0 SET, 1 ADD, 2 XOR, 3 ROL, 4 SAVE, 5 LOAD, 6 JZ, 7 JNZ, 8 MUL, 9 END");
    puts("help / quit. One performance per connection.");
}
static void perform(const char *hex) {
    unsigned char raw[MAX_NOTES * WIRE_SIZE];
    Note notes[MAX_NOTES];
    int bytes = decode_hex(hex, raw, sizeof(raw));
    if (bytes <= 0 || bytes % WIRE_SIZE) { puts("rejected: score framing"); return; }
    size_t count = (size_t)bytes / WIRE_SIZE;
    if (!verify(notes, raw, count)) { puts("rejected: score verification"); return; }
    unsigned char random_offset;
    random_bytes(&random_offset, 1);
    unsigned char *mapping = mmap(NULL, PAGE_SIZE * 3, PROT_NONE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) fatal("stage unavailable");
    unsigned char *stage = mapping + PAGE_SIZE;
    if (mprotect(stage, PAGE_SIZE, PROT_READ | PROT_WRITE)) fatal("stage unavailable");
    unsigned char *entry = stage + ((random_offset & 15) * 16);
    size_t length = compile(entry, notes, count);
    if (length + (size_t)(entry - stage) > PAGE_SIZE) fatal("score too large");
    if (mprotect(stage, PAGE_SIZE, PROT_READ | PROT_EXEC)) fatal("stage unavailable");
    uint64_t voices[8] = {0};
    printf("accepted notes=%zu; curtain up\n", count);
    sandbox();
    uint64_t result = ((Performance)(uintptr_t)entry)(voices);
    printf("result=%016" PRIx64 "\n", result);
    for (unsigned i = 0; i < 8; i++) printf("voice%u=%016" PRIx64 "\n", i, voices[i]);
    puts("curtain down");
    _exit(0);
}
int main(void) {
    initialize_io();
    puts("POCKET ORCHESTRA / school concert firmware 1.6");
    puts("Eight voices, one accumulator, no wrong notes. Type help.");
    char line[MAX_NOTES * WIRE_SIZE * 2 + 64];
    for (unsigned attempt = 0; attempt < 16; attempt++) {
        write_all(1, "score> ", 7);
        if (!read_line(line, sizeof(line))) return 0;
        if (!strcmp(line, "quit")) return 0;
        if (!strcmp(line, "help")) help();
        else if (!strncmp(line, "load ", 5)) perform(line + 5);
        else puts("unknown command");
    }
    return 0;
}
