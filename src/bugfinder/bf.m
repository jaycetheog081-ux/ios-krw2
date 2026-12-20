//
//  bf.m
//  ios-krw2 — kernel bug hunter module
//
//  Everything is read-only / passive: no kernel memory access, no exploit
//  trigger. Safe to run on any device from the app sandbox.
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <IOKit/IOKitLib.h>
#import <mach/mach.h>
#import <sys/sysctl.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <stdarg.h>

#import "bf.h"
#include "../../third_party/darksword/XPF/src/decompress.h"

// kIOMainPortDefault is not exported on iPhoneOS SDKs.
#undef kIOMainPortDefault
#define kIOMainPortDefault MACH_PORT_NULL

extern void log_write(const char *msg);

static void bf_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void bf_log(const char *fmt, ...) {
    char b[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    log_write(b);
}

static uint32_t bf_rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t bf_rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

#pragma mark - 1. live kread-class CVE matrix (advisory-derived)

typedef struct {
    const char *cve;
    const char *component;
    const char *impact;
    const char *fixed;      // first release that carries the fix
} bf_cve_t;

// Sources: Apple security advisories 150141 (iOS 27.3) and 149230 (iOS 27.2).
// A row is live on this device when device iOS version < fixed.
static const bf_cve_t kBfCves[] = {
    // ---- fixed in 27.3 -> live on 27.0 .. 27.2.1 ----
    { "CVE-2026-132470", "Compression",    "app may disclose kernel memory",                     "27.3" },
    { "CVE-2026-112411", "Compression",    "app may disclose kernel memory",                     "27.3" },
    { "CVE-2026-132557", "SMB",            "app may read kernel memory (integer overflow)",      "27.3" },
    { "CVE-2026-132508", "Logging",        "attacker may read kernel memory (race)",             "27.3" },
    { "CVE-2026-132539", "CoreIO",         "malicious USB device may read kernel memory",        "27.3" },
    { "CVE-2026-113927", "IOHIDFamily",    "app may leak sensitive kernel state",                "27.3" },
    { "CVE-2026-132416", "Kernel",         "app may determine kernel memory layout",             "27.3" },
    // ---- fixed in 27.2 -> live only on 27.0 .. 27.1 (and earlier) ----
    { "CVE-2026-132412", "AppleFSCompression", "app may disclose kernel memory",                  "27.2" },
    { "CVE-2026-65387",  "AppleFSCompression", "app may disclose kernel memory (OOB read)",       "27.2" },
    { "CVE-2026-113910", "Compression",    "app may disclose kernel memory",                     "27.2" },
    { "CVE-2026-112466", "AVEVideoEncoder","app may read kernel memory (OOB read)",              "27.2" },
    { "CVE-2026-112465", "AVEVideoEncoder","app may read kernel memory (OOB read)",              "27.2" },
    { "CVE-2026-112515", "IOHIDFamily",    "attacker may read kernel memory (OOB read)",         "27.2" },
    { "CVE-2026-112554", "IOStorageFamily","app may read kernel memory (OOB read)",              "27.2" },
    { "CVE-2026-112657", "Kernel",         "app may disclose kernel memory",                     "27.2" },
    { "CVE-2026-112665", "Kernel",         "app may determine kernel memory layout",             "27.2" },
    { "CVE-2026-112479", "USB",            "malicious USB device may read kernel memory",        "27.2" },
    { NULL, NULL, NULL, NULL }
};

static BOOL bf_ver_lt(NSString *a, NSString *b) {
    return [a compare:b options:NSNumericSearch] == NSOrderedAscending;
}

static void bf_cve_scan(void) {
    NSString *ver = [[UIDevice currentDevice] systemVersion];
    int live = 0, total = 0;
    bf_log("[bf] ---- live kread-class CVE matrix (iOS %s) ----", ver.UTF8String);
    for (int i = 0; kBfCves[i].cve; i++) {
        total++;
        NSString *fixed = [NSString stringWithUTF8String:kBfCves[i].fixed];
        if (bf_ver_lt(ver, fixed)) {
            live++;
            bf_log("[bf] LIVE  %s  %-18s  %s  (fixed %s)",
                   kBfCves[i].cve, kBfCves[i].component, kBfCves[i].impact, kBfCves[i].fixed);
        }
    }
    bf_log("[bf] %d/%d kread-class rows live on iOS %s (others patched)",
           live, total, ver.UTF8String);
}

#pragma mark - 2. app-reachable IOKit surface scan

static void bf_strlower(char *s) {
    for (; *s; s++) if (*s >= 'A' && *s <= 'Z') *s = (char)(*s - 'A' + 'a');
}

static void bf_scan_iokit(void) {
    static const char *kw[] = {
        "surface", "jpeg", "ave", "hid", "smb", "apfs", "compress", "logging",
        "display", "gpu", "ane", "sep", "usb", "camera", "isp", "dart", "nvme",
        "nand", "usb", "wlan", "bluetooth", "gatekeeper", "amfi", NULL
    };
    io_iterator_t it = 0;
    CFMutableDictionaryRef match = IOServiceMatching("IOService");
    if (!match) { bf_log("[bf] iokit: IOServiceMatching failed"); return; }
    kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault, match, &it);
    if (kr != KERN_SUCCESS || !it) {
        bf_log("[bf] iokit: no iterator (kr=0x%x) — sandbox may block registry scan", kr);
        return;
    }

    int total = 0, hits = 0, opened = 0, printed = 59;
    io_object_t o;
    while ((o = IOIteratorNext(it)) != 0) {
        total++;
        io_name_t name = {0}, cls = {0};
        IORegistryEntryGetName(o, name);
        IOObjectGetClass(o, cls);
        char lc[256];
        snprintf(lc, sizeof(lc), "%s %s", name, cls);
        bf_strlower(lc);
        int interesting = 0;
        for (int i = 0; kw[i]; i++) {
            if (strstr(lc, kw[i])) { interesting = 1; break; }
        }
        if (interesting) {
            hits++;
            io_connect_t conn = 0;
            kern_return_t okr = IOServiceOpen(o, mach_task_self(), 0, &conn);
            if (okr == KERN_SUCCESS) {
                opened++;
                IOServiceClose(conn);
            }
            if (printed > 0) {
                printed--;
                bf_log("[bf] iokit  %-28s [%-26s] open=%s",
                       name, cls, okr == KERN_SUCCESS ? "YES" : "no");
            }
        }
        IOObjectRelease(o);
        if (total > 8000) break;
    }
    IOObjectRelease(it);
    bf_log("[bf] iokit total=%d matching=%d opened=%d (open=YES means no entitlement gate)",
           total, hits, opened);
}

#pragma mark - 3. kernelcache inventory + kext delta

static NSDictionary *bf_prelink_map(const uint8_t *m, size_t len, NSString **buildOut) {
    if (len < 32 || bf_rd32(m) != 0xfeedfacfU) return nil;
    uint32_t ncmds = bf_rd32(m + 16);
    size_t p = 32;
    for (uint32_t i = 0; i < ncmds && p + 8 <= len; i++) {
        uint32_t cmd = bf_rd32(m + p);
        uint32_t cmdsize = bf_rd32(m + p + 4);
        if (cmdsize < 8 || p + cmdsize > len) break;
        if (cmd == 0x19 && cmdsize >= 72) { // LC_SEGMENT_64
            const char *segname = (const char *)(m + p + 8);
            uint64_t fileoff = bf_rd64(m + p + 40);
            uint64_t filesize = bf_rd64(m + p + 48);
            if (strncmp(segname, "__PRELINK_INFO", 14) == 0 &&
                fileoff + filesize <= len && filesize > 64) {
                NSData *pl = [NSData dataWithBytes:m + fileoff length:(NSUInteger)filesize];
                NSError *err = nil;
                id root = [NSPropertyListSerialization propertyListWithData:pl
                                                                    options:0
                                                                     format:NULL
                                                                      error:&err];
                if (![root isKindOfClass:[NSDictionary class]]) {
                    bf_log("[bf] kc: prelink plist parse failed (%s)",
                           err ? err.localizedDescription.UTF8String : "?");
                    return nil;
                }
                NSDictionary *rd = (NSDictionary *)root;
                if (buildOut) *buildOut = rd[@"KMBuildVersion"];
                NSMutableDictionary *map = [NSMutableDictionary dictionary];
                NSArray *arr = rd[@"_PrelinkInfoDictionary"];
                for (id item in arr) {
                    if (![item isKindOfClass:[NSDictionary class]]) continue;
                    NSDictionary *kd = (NSDictionary *)item;
                    NSString *kid = kd[@"CFBundleIdentifier"];
                    NSNumber *sz = kd[@"_PrelinkExecutableSize"];
                    if (kid && sz) map[kid] = sz;
                }
                return map;
            }
        }
        p += cmdsize;
    }
    return nil;
}

static void bf_kc_list_relevant(NSDictionary *map, NSString *build, const char *tag) {
    static const char *kw[] = {
        "applefscompression", "iohidfamily", "smb", "apfs", "logging", "ave",
        "jpeg", "surface", "applemobilefileintegrity", "sandbox", "applekeystore",
        "filesystem", "usb", "thunderbolt", "appleh16", "ane", "coremedia",
        "coreaudio", "hfs", "exclave", "sepos", NULL
    };
    bf_log("[bf] kc[%s]: build=%s kexts=%lu", tag,
           build ? build.UTF8String : "?", (unsigned long)map.count);
    int shown = 0;
    NSArray *keys = [[map allKeys] sortedArrayUsingSelector:@selector(compare:)];
    for (NSString *kid in keys) {
        char lc[256];
        snprintf(lc, sizeof(lc), "%s", kid.lowercaseString.UTF8String ?: "");
        int hit = 0;
        for (int i = 0; kw[i]; i++) if (strstr(lc, kw[i])) { hit = 1; break; }
        if (!hit) continue;
        bf_log("[bf] kc[%s]  %-46s size=%llu", tag, kid.UTF8String,
               [map[kid] unsignedLongLongValue]);
        if (++shown >= 60) { bf_log("[bf] kc[%s]: ... (more relevant kexts omitted)", tag); break; }
    }
}

static NSDictionary *bf_decode_kc(NSString *path, NSString **buildOut, size_t *outLen) {
    NSData *data = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
    if (!data.length) { bf_log("[bf] kc: cannot read %s", path.UTF8String ?: "?"); return nil; }
    size_t decLen = 0;
    void *dec = kdecompress(data.bytes, data.length, &decLen);
    if (!dec || decLen < 32) {
        bf_log("[bf] kc: decompress failed for %s (len=%zu)", path.lastPathComponent.UTF8String,
               (size_t)data.length);
        if (dec) free(dec);
        return nil;
    }
    NSDictionary *map = bf_prelink_map((const uint8_t *)dec, decLen, buildOut);
    if (outLen) *outLen = decLen;
    free(dec);
    return map;
}

static void bf_kernelcache_scan(NSString *kcPath, NSString *refPath) {
    NSFileManager *fm = [NSFileManager defaultManager];
    if (!kcPath.length || ![fm fileExistsAtPath:kcPath]) {
        bf_log("[bf] kc: no kernelcache at %s — skip (run 内核加载 first)",
               kcPath ? kcPath.UTF8String : "(null)");
        return;
    }
    NSString *build = nil;
    size_t decLen = 0;
    NSDictionary *cur = bf_decode_kc(kcPath, &build, &decLen);
    if (!cur.count) { bf_log("[bf] kc: no __PRELINK_INFO kext map in current kernelcache"); return; }
    bf_log("[bf] kc: decoded %s -> %zu bytes", kcPath.lastPathComponent.UTF8String, decLen);
    bf_kc_list_relevant(cur, build, "cur");

    if (!refPath.length || ![fm fileExistsAtPath:refPath]) {
        bf_log("[bf] kc: no reference kernelcache at %s — skipping delta",
               refPath ? refPath.UTF8String : "(none)");
        return;
    }
    NSString *refBuild = nil;
    size_t refLen = 0;
    NSDictionary *ref = bf_decode_kc(refPath, &refBuild, &refLen);
    if (!ref.count) return;
    bf_kc_list_relevant(ref, refBuild, "ref");

    NSMutableArray *changed = [NSMutableArray array];
    for (NSString *k in cur) {
        NSNumber *a = cur[k];
        NSNumber *b = ref[k];
        if (!b) continue;
        if (a.longLongValue != b.longLongValue) {
            [changed addObject:@[k, a, b]];
        }
    }
    [changed sortUsingComparator:^NSComparisonResult(NSArray *x, NSArray *y) {
        long long dx = [x[2] longLongValue] - [x[1] longLongValue];
        long long dy = [y[2] longLongValue] - [y[1] longLongValue];
        long long ax = dx < 0 ? -dx : dx, ay = dy < 0 ? -dy : dy;
        if (ax > ay) return NSOrderedAscending;
        if (ax < ay) return NSOrderedDescending;
        return [x[0] compare:y[0]];
    }];
    int shown = 0;
    for (NSArray *e in changed) {
        long long d = [e[2] longLongValue] - [e[1] longLongValue];
        bf_log("[bf] kext-delta  %-46s %8llu -> %8llu (%+lld)",
               [e[0] UTF8String], [e[1] unsignedLongLongValue],
               [e[2] unsignedLongLongValue], d);
        if (++shown >= 100) { bf_log("[bf] kext-delta: ... truncated"); break; }
    }
    bf_log("[bf] kext-delta: %lu kexts changed size (cur vs ref)", (unsigned long)changed.count);
}

#pragma mark - entry

void bf_run_hunt(const char *kernelcache_path) {
    @autoreleasepool {
        char machine[128] = {0}; size_t sl = sizeof(machine);
        if (sysctlbyname("hw.machine", machine, &sl, NULL, 0) != 0) machine[0] = 0;
        char osbuild[128] = {0}; sl = sizeof(osbuild);
        if (sysctlbyname("kern.osversion", osbuild, &sl, NULL, 0) != 0) osbuild[0] = 0;

        bf_log("[bf] ================ kernel bug hunt ================");
        bf_log("[bf] device=%s  iOS %s  build=%s",
               machine[0] ? machine : "?",
               [[[UIDevice currentDevice] systemVersion] UTF8String],
               osbuild[0] ? osbuild : "?");

        bf_cve_scan();
        bf_scan_iokit();

        NSString *path = kernelcache_path ? [NSString stringWithUTF8String:kernelcache_path] : nil;
        if (!path.length) {
            NSString *doc = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
            path = [doc stringByAppendingPathComponent:@"kernelcache"];
        }
        bf_kernelcache_scan(path, [path stringByAppendingString:@".ref"]);
        bf_log("[bf] ================ hunt complete ================");
    }
}
