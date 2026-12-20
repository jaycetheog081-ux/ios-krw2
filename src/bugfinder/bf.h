//
//  bf.h
//  ios-krw2 — kernel bug hunter module
//
//  In-app helper for locating kread-class kernel bugs:
//    1. live CVE matrix for the running iOS build (advisory-derived)
//    2. app-reachable IOKit surface scan
//    3. kernelcache inventory / kext-size delta between two kernelcaches
//

#ifndef BF_H
#define BF_H

#ifdef __cplusplus
extern "C" {
#endif

/// Run the full bug hunt and write everything through log_write().
/// kernelcache_path may be NULL — then Documents/kernelcache is used if present.
/// A second kernelcache at "<kernelcache_path>.ref" (if present) is decoded and
/// diffed kext-by-kext against it (kext delta, the patch-diff first pass).
void bf_run_hunt(const char *kernelcache_path);

#ifdef __cplusplus
}
#endif

#endif /* BF_H */
