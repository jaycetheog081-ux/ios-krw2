#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <capstone/capstone.h>
int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb"); fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    unsigned char *buf = malloc(n); fread(buf, 1, n, f); fclose(f);
    csh h; cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &h);
    cs_insn *ins = cs_malloc(h);
    const uint8_t *p = buf; size_t rem = n; uint64_t addr = 0; size_t bad = 0;
    while (rem >= 4) {
        if (cs_disasm_iter(h, &p, &rem, &addr, ins)) {
            printf("%lx\t%s\t%s\n", (unsigned long)ins->address, ins->mnemonic, ins->op_str);
        } else {
            uint32_t w; memcpy(&w, p, 4);
            printf("%lx\t.word\t0x%08x\n", (unsigned long)addr, w);
            p += 4; rem -= 4; addr += 4; bad++;
        }
    }
    fprintf(stderr, "bad=%zu total=%llu\n", bad, (unsigned long long)(n/4));
    cs_free(ins, 1); cs_close(&h); return 0;
}
