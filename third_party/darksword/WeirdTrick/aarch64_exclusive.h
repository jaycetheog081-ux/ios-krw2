//
//  aarch64_exclusive.h
//  darksword-kexploit-fun
//
//  Created by seo on 9/22/26.
//

static inline uint32_t ldxr32(volatile uint32_t *p)
{
    uint32_t v;
    __asm__ volatile ("ldxr %w0, [%1]" : "=r"(v) : "r"(p) : "memory");
    return v;
}

static inline int stxr32(uint32_t v, volatile uint32_t *p)
{
    uint32_t status;
    __asm__ volatile ("stxr %w0, %w2, [%1]"
                      : "=&r"(status)
                      : "r"(p), "r"(v)
                      : "memory");
    return (int)status;
}

static inline void clrex(void)
{
    __asm__ volatile ("clrex" ::: "memory");
}
