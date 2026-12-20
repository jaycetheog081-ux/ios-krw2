//
//  dp_ave_bridge.h
//  ios-krw2 — DopaminePlus AVE backend bridge
//
//  Bridges the DopaminePlus AppleAVE2 exploit (CVE-2026-112466 kread /
//  CVE-2026-112470 kwrite) into the ios-krw2 KRW layer.
//
//  Source exploit copied unchanged from:
//    mkz-lena/DopaminePlus @ 8439a5f  (Xen0n/ave_exploit.{h,m})
//

#ifndef dp_ave_bridge_h
#define dp_ave_bridge_h

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Run the DopaminePlus AVE exploit: probe -> setup_kread -> setup_kwrite.
/// Returns 0 when kread is ready and the AVE backend is selected as the
/// active KRW backend; -1 otherwise (darksword fallback should run).
int dp_ave_run(void);

/// Non-zero once the AVE backend is selected as the active KRW backend.
int dp_ave_active(void);

/// Non-zero when the AVE kread / kwrite primitives report ready.
int dp_ave_kread_ready(void);
int dp_ave_kwrite_ready(void);

/// Backend read/write entry points (called from krw.m when active).
uint64_t dp_ave_kread64(uint64_t addr);
uint32_t dp_ave_kread32(uint64_t addr);
int      dp_ave_kwrite64(uint64_t addr, uint64_t value);
int      dp_ave_kwrite32(uint64_t addr, uint32_t value);

/// Teardown — invalidates sessions and clears the active flag.
void dp_ave_teardown(void);

#ifdef __cplusplus
}
#endif

#endif /* dp_ave_bridge_h */
