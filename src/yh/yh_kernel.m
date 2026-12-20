//
//  yh_kernel.m
//  ios-krw2 / 对照 YH 结构
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <sys/sysctl.h>
#import <sys/stat.h>
#import <stdarg.h>
#import <string.h>
#import <math.h>
#import <dirent.h>
#import <errno.h>
#import <fcntl.h>
#import <unistd.h>

#import "yh_kernel.h"
#import "../ave/dp_ave_bridge.h"
#import "../compression/decmpfs_kread.h"
#import "../kexploit/kexploit_opa334.h"
#import "../kexploit/krw.h"
#import "../kexploit/kutils.h"
#import "../kexploit/xpaci.h"
#import "../ipc/rcgame.h"

extern bool g_RC_verbose;

// kexploit_opa334.h 把 printf 换成了 log_write，这里直接调 log_write
extern void log_write(const char *msg);
#undef printf

extern uint64_t rwSocketPcb;


// XPF（darksword 自带源码）
extern int  xpf_start_with_kernel_path(const char *kernelPath);
extern uint64_t xpf_item_resolve(const char *name);
extern const char *xpf_get_error(void);
extern void xpf_stop(void);

static int      g_ready = 0;
static uint64_t g_kbase = 0;
static uint64_t g_kslide = 0;
static char     g_err[512] = {0};
static ds_progress_cb g_progress = NULL;
static ds_progress_cb g_log = NULL;

static id       g_kernelcache_path = nil;
static int      g_xpf_started = 0;
static int      g_force_parse = 0;

static void yh_logf(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    char line[1100];
    snprintf(line, sizeof(line), "%s\n", buf);
    log_write(line);
    if (g_log) g_log(buf);
}

void setkernerror(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_err, sizeof(g_err), fmt, ap);
    va_end(ap);
}

const char *lastkernerror(void) { return g_err[0] ? g_err : "unknown"; }

void ds_set_progress_callback(ds_progress_cb cb) { g_progress = cb; }
void ds_set_log_callback(ds_progress_cb cb) { g_log = cb; }

#pragma mark - 内置表

static void sysctl_string(const char *key, char *out, size_t len) {
    size_t sz = len;
    if (sysctlbyname(key, out, &sz, NULL, 0) != 0) out[0] = 0;
}

// 对应 YH 的 install_builtin_kernel_symbol_offsets：
// 命中 = 静态 offsets.m 覆盖当前系统，跳过下载与解析。
int install_builtin_kernel_symbol_offsets(void) {
    char machine[128] = {0};
    char kernver[256] = {0};
    sysctl_string("hw.machine", machine, sizeof(machine));
    sysctl_string("kern.version", kernver, sizeof(kernver));

    NSString *ver = [[UIDevice currentDevice] systemVersion];
    NSArray<NSString *> *parts = [ver componentsSeparatedByString:@"."];
    NSInteger major = parts.count ? parts[0].integerValue : 0;
    NSInteger minor = parts.count > 1 ? parts[1].integerValue : 0;

    yh_logf("[builtin] machine=%s kern=%s os=%ld.%ld", machine, kernver, (long)major, (long)minor);

    if (!machine[0] || !kernver[0]) {
        yh_logf("[builtin] sysctl failed, give up");
        return 0;
    }

    // offsets.m 覆盖 17.x / 18.x / 26.x
    if (major == 17 || major == 18 || major == 26) {
        if (major == 17 && minor > 7) return 0;
        if (major == 18 && minor > 7) return 0;
        if (major == 26 && minor > 7) return 0;
        yh_logf("[builtin] hit %ld.%ld, skip download+parse", (long)major, (long)minor);
        return 1;
    }
    return 0;
}

#pragma mark - XPF 解析

static int resolve_important_symbols(void) {
    const char *names[] = {
        "kernelSymbol.kernproc",
        "kernelSymbol.rootvnode",
        "kernelStruct.proc.struct_size",
        "kernelSymbol.allproc",
    };
    uint64_t vals[4] = {0};

    for (int i = 0; i < 4; i++) {
        vals[i] = xpf_item_resolve(names[i]);
        if (!vals[i]) {
            setkernerror("failed to resolve important kernel symbols: %s", names[i]);
            yh_logf("[xpf] failed to resolve important kernel symbols: %s", names[i]);
            return -1;
        }
        yh_logf("[xpf] %s: 0x%llx", names[i], vals[i]);
    }

    for (int i = 0; i < 4; i++) {
        if (vals[i] < 0xfffffff000000000ULL) {
            setkernerror("invalid kernel symbol addresses: %s=0x%llx", names[i], vals[i]);
            yh_logf("[xpf] invalid kernel symbol addresses: %s=0x%llx", names[i], vals[i]);
            return -1;
        }
    }
    return 0;
}

#pragma mark - dlkerncache

int dlkerncache(const char *path) {
    g_err[0] = 0;

    if (!g_force_parse && install_builtin_kernel_symbol_offsets()) {
        yh_logf("(builtin) kernel offsets resolved from builtin table");
        yh_logf("builtin offsets table hit, skip download+parse");
        return 0;
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *cachePath = path ? [NSString stringWithUTF8String:path] : nil;

    if (cachePath && [fm fileExistsAtPath:cachePath]) {
        yh_logf("using cached kernelcache");
    } else {
        yh_logf("========== grab_kernelcache ==========");
        char machine[128] = {0};
        char kernver[256] = {0};
        char build[64] = {0};
        sysctl_string("hw.machine", machine, sizeof(machine));
        sysctl_string("kern.osversion", build, sizeof(build));

        NSString *dir = cachePath.stringByDeletingLastPathComponent;
        if (!dir.length) dir = NSTemporaryDirectory();
        [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];

        char buf[64] = {0};
        if (build[0] && machine[0]) {
            snprintf(buf, sizeof(buf), "%s_%s", machine, build);
        } else {
            snprintf(buf, sizeof(buf), "kernelcache");
        }
        char *got = grab_kernelcache(machine, build, dir.fileSystemRepresentation);
        if (!got) {
            setkernerror("kernelcache download failed");
            yh_logf("kernelcache download failed");
            return -1;
        }
        cachePath = [NSString stringWithUTF8String:got];
        free(got);
    }

    g_kernelcache_path = cachePath;

    int rc = xpf_start_with_kernel_path(cachePath.fileSystemRepresentation);
    if (rc != 0) {
        const char *e = xpf_get_error();
        setkernerror("xpf start error: %s", e ? e : "?");
        yh_logf("xpf start error: %s", e ? e : "?");
        return -2;
    }
    g_xpf_started = 1;

    if (resolve_important_symbols() != 0) {
        yh_logf("xpf dict failed, continuing without offsets");
        return -3;
    }
    return 0;
}

#pragma mark - offsets

// 把 XPF 结果写进 off_*（darksword 的全局变量）
int xpf_offsets_init(void) {
    if (!g_xpf_started) return -1;

    struct { const char *name; uint32_t *dst; } map[] = {
        { "kernelStruct.proc.struct_size", NULL },
    };
    (void)map;

    uint64_t v;
    if ((v = xpf_item_resolve("kernelStruct.task.itk_space"))) off_task_itk_space = (uint32_t)v;
    if ((v = xpf_item_resolve("kernelStruct.vm_map.pmap")))    off_task_map = (uint32_t)v;
    if ((v = xpf_item_resolve("kernelSymbol.task_crashinfo_release_ref")) ) { /* 依赖链 */ }

    yh_logf("[xpf] offsets applied");
    return 0;
}

#pragma mark - 目标进程探测（有限次映射读，不做全段扫描）

// 规矩沿用上面几版已经稳定的部分：内核 r/w -> socket 链 -> 目标 proc -> vm_map 页映射读。
// 只读固定偏移和已知结构，读的次数是几十次量级；
// 不做全段扫描——连续上千次 vm_create_shmem_with_object 会把这个 App 顶掉。

static uint8_t g_scanpg[0x4000];
static uint64_t g_data_lo = 0, g_data_hi = 0, g_bss_lo = 0, g_bss_hi = 0;

#define YHPAGE      0x4000ULL
#define YH_HEAP_HI  0x800000000ULL

static uint64_t yle64(const void *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static uint32_t yle32(const void *p) { uint32_t v; memcpy(&v, p, 4); return v; }

static uint64_t g_img_lo = 0, g_img_hi = 0;

typedef struct {
    char     name[17];
    uint64_t vmaddr, vmsize, fileoff, filesize;
    uint32_t maxprot, initprot;
} yh_seg;

static int yh_parse_macho(uint64_t base, yh_seg *segs, int maxseg)
{
    uint8_t hdr[32];
    if (!cg_read(base, hdr, 32)) return -1;
    if (yle32(hdr) != 0xfeedfacfU) return -1;
    uint32_t ncmds = yle32(hdr + 16);
    uint32_t sizeofcmds = yle32(hdr + 20);
    if (ncmds == 0 || ncmds > 1024 || sizeofcmds < 8 || sizeofcmds > 0x40000) return -1;
    uint8_t *cmds = malloc(sizeofcmds);
    if (!cmds) return -1;
    if (!cg_read(base + 32, cmds, sizeofcmds)) { free(cmds); return -1; }
    int n = 0;
    uint32_t off = 0;
    for (uint32_t i = 0; i < ncmds && off + 8 <= sizeofcmds; i++) {
        uint32_t cmd = yle32(cmds + off), sz = yle32(cmds + off + 4);
        if (sz < 8 || off + sz > sizeofcmds) break;
        if (cmd == 0x19 && n < maxseg && sz >= 72) {
            yh_seg *s = &segs[n++];
            memset(s, 0, sizeof(*s));
            memcpy(s->name, cmds + off + 8, 16);
            s->name[16] = 0;
            s->vmaddr   = yle64(cmds + off + 24);
            s->vmsize   = yle64(cmds + off + 32);
            s->fileoff  = yle64(cmds + off + 40);
            s->filesize = yle64(cmds + off + 48);
            s->maxprot  = yle32(cmds + off + 56);
            s->initprot = yle32(cmds + off + 60);
        }
        off += sz;
    }
    free(cmds);
    return n;
}

static int yh_is_heap(uint64_t v)
{
    uint64_t lo = g_data_hi ? g_data_hi : g_img_hi;
    return v && !(v & 7) && v > lo && v < YH_HEAP_HI;
}

// 指针可能带 arm64e PAC 签名：先按原值判断，再剥签名判断
static int yh_heap_norm(uint64_t v, uint64_t *out)
{
    if (yh_is_heap(v)) { if (out) *out = v; return 1; }
    uint64_t a = xpaci(v);
    if (a != v && yh_is_heap(a)) { if (out) *out = a; return 1; }
    return 0;
}

static int yh_in_text(uint64_t v)
{
    // 1.26 的 C++ vtable 落在 __DATA __const（比如 0x10bef3dc8），不在 __TEXT，
    // 所以合法镜像地址范围按 [__TEXT 起点, __DATA 末尾) 算
    uint64_t hi = g_data_hi ? g_data_hi : g_img_hi;
    return v >= g_img_lo && v < hi;
}

// arm64e 的指针可能带 PAC 签名，比对 __TEXT 前先剥签名
static uint64_t yh_norm_ptr(uint64_t v)
{
    return xpaci(v);
}

static int yh_in_text_pac(uint64_t v)
{
    if (yh_in_text(v)) return 1;
    uint64_t a = xpaci(v);
    return a != v && yh_in_text(a);
}

// 对象头：vtable 指回 __TEXT
static int yh_obj_ok(uint64_t o)
{
    uint64_t vt = 0;
    if (!yh_is_heap(o)) return 0;
    if (!cg_read(o, &vt, 8)) return 0;
    return yh_in_text_pac(vt);
}

static float yhf(const void *p)
{
    float f;
    memcpy(&f, p, 4);
    return f;
}

// FMinimalViewInfo：Location +0x0，Rotation +0x18，FOV +0x24
static int yh_pov_ok(uint64_t pov, float outLoc[3], float outRot[3], float *outFov)
{
    uint8_t b[0x40];
    if (!cg_read(pov, b, sizeof(b))) return 0;
    float x = yhf(b + 0x0), y = yhf(b + 0x4), z = yhf(b + 0x8);
    float p = yhf(b + 0x18), ya = yhf(b + 0x1c), r = yhf(b + 0x20);
    float fov = yhf(b + 0x24);
    if (!(fov > 20.f && fov < 130.f)) return 0;
    if (!(p > -89.9f && p < 89.9f)) return 0;
    if (!(ya > -180.f && ya < 180.f)) return 0;
    if (!(fabsf(r) < 1.f)) return 0;
    if (!(fabsf(x) < 1e6f && fabsf(y) < 1e6f && fabsf(z) < 1e6f)) return 0;
    if (x == 0.f && y == 0.f && z == 0.f) return 0;
    outLoc[0] = x; outLoc[1] = y; outLoc[2] = z;
    outRot[0] = p; outRot[1] = ya; outRot[2] = r;
    *outFov = fov;
    return 1;
}

#pragma mark UWorld / ULevel

// UWorld::PersistentLevel = +0x30，ULevel::OwningWorld = +0xB8（SDK 结构表）
// 三个条件同时成立才算真正的 UWorld，避免把别的对象当世界
static int yh_world_check(uint64_t o, uint64_t *lvlOut)
{
    uint64_t cls = 0, lvl = 0, vtb = 0;
    uint8_t lb[0xD0];
    if (!yh_obj_ok(o)) return 0;
    if (!cg_read(o + 0x10, &cls, 8) || !yh_heap_norm(cls, &cls)) return 0;
    if (!cg_read(cls, &vtb, 8) || !yh_in_text_pac(vtb)) return 0;
    if (!cg_read(o + 0x30, &lvl, 8) || !yh_heap_norm(lvl, &lvl)) return 0;
    if (!yh_obj_ok(lvl)) return 0;
    if (!cg_read(lvl, lb, sizeof(lb))) return 0;
    // ULevel 里回指 world 的就是 OwningWorld（1.23 SDK 在 0xB8；整段搜，不写死位置）
    for (uint32_t i = 0; i + 8 <= sizeof(lb); i += 8) {
        if (yle64(lb + i) == o) {
            if (lvlOut) *lvlOut = lvl;
            return 1;
        }
    }
    return 0;
}

// FUObjectArray 判定：值 → 结构；+0x10 是 ObjObjects（TUObjectArray）
// TUObjectArray +0x0 → chunk 数组；chunk[0] → FUObjectItem 数组；item[0].Object 有 __TEXT 里的 vtable
static int yh_objarray_check(uint64_t p, uint64_t *chunksOut)
{
    uint64_t q = 0, chunk = 0, obj = 0, vt = 0;
    if (!yh_is_heap(p)) return 0;
    if (!cg_read(p + 0x10, &q, 8) || !yh_is_heap(q)) return 0;
    if (!cg_read(q, &chunk, 8) || !yh_is_heap(chunk)) return 0;
    if (!cg_read(chunk, &obj, 8) || !yh_is_heap(obj)) return 0;
    if (!cg_read(obj, &vt, 8) || !yh_in_text_pac(vt)) return 0;
    if (chunksOut) *chunksOut = q;
    return 1;
}

// 校验地址 t 处的 TUObjectArray：+0x0 Objects、+0x14 NumElements
static int yh_tuobj_info(uint64_t t, uint64_t *chunksOut, uint32_t *numOut)
{
    uint64_t chunks = 0;
    uint32_t num = 0;
    if (!t || !cg_read(t, &chunks, 8)) return 0;
    chunks = yh_norm_ptr(chunks);
    if (!yh_is_heap(chunks)) return 0;
    if (!cg_read(t + 0x14, &num, 4) || num == 0 || num > 2000000) return 0;
    if (chunksOut) *chunksOut = chunks;
    if (numOut) *numOut = num;
    return 1;
}

// TUObjectArray 结构体地址 t（+0x0 Objects，+0x14 NumElements）
// 逐块扫对象，找通过 UWorld 结构自校验的对象（有上限，避免拖死）
static uint64_t yh_world_from_tuobjectarray(uint64_t t, uint64_t *lvlOut, uint32_t *scannedOut)
{
    uint64_t chunks = 0;
    uint32_t num = 0;
    if (scannedOut) *scannedOut = 0;
    if (!yh_tuobj_info(t, &chunks, &num)) return 0;

    char lb[200];
    snprintf(lb, sizeof(lb), "[对象数组] Objects=%#llx NumElements=%u\n",
             (unsigned long long)chunks, num);
    log_write(lb);

    const uint32_t per = 0x10000;       // NumElementsPerChunk
    const uint32_t batch = 256;
    const uint64_t itemSize = 0x18;
    const uint32_t maxScan = 200000;    // 上限，找到即停
    uint8_t *items = malloc((size_t)batch * itemSize);
    if (!items) return 0;

    uint32_t scanned = 0;
    uint64_t found = 0;
    uint64_t nVt = 0, nLvl = 0, nWc = 0;
    int sample = 0;
    int hits = 0;
    for (uint32_t c = 0; (uint64_t)c * per < num && scanned < maxScan; c++) {
        uint64_t chunkPtr = 0;
        if (!cg_read(chunks + (uint64_t)c * 8, &chunkPtr, 8)) break;
        chunkPtr = yh_norm_ptr(chunkPtr);
        if (!yh_is_heap(chunkPtr)) break;
        uint32_t remain = num - c * per;
        uint32_t cnt = remain < per ? remain : per;
        for (uint32_t i = 0; i < cnt && scanned < maxScan; i += batch) {
            uint32_t n = cnt - i < batch ? cnt - i : batch;
            if (scanned + n > maxScan) n = maxScan - scanned;
            if (!cg_read(chunkPtr + (uint64_t)i * itemSize, items, (uint64_t)n * itemSize)) break;
            for (uint32_t j = 0; j < n; j++) {
                uint64_t o = yle64(items + (size_t)j * itemSize);
                if (!yh_is_heap(o)) {
                    uint64_t ox = yh_norm_ptr(o);
                    o = yh_is_heap(ox) ? ox : 0;
                }
                scanned++;
                if (!o) continue;
                // 对象首 8 字节是 vtable（1.26 落在 __DATA __const，yh_in_text 现在覆盖镜像全区）
                uint64_t ovt = 0;
                if (!cg_read(o, &ovt, 8) || !yh_in_text_pac(ovt)) continue;
                nVt++;
                if (sample < 5) {
                    sample++;
                    uint64_t f10 = 0, f18 = 0, f20 = 0, f30 = 0;
                    cg_read(o + 0x10, &f10, 8);
                    cg_read(o + 0x18, &f18, 8);
                    cg_read(o + 0x20, &f20, 8);
                    cg_read(o + 0x30, &f30, 8);
                    snprintf(lb, sizeof(lb), "[对象样本] o=%#llx vt=%#llx +10=%#llx +18=%#llx +20=%#llx +30=%#llx\n",
                             (unsigned long long)o, (unsigned long long)ovt,
                             (unsigned long long)f10, (unsigned long long)f18,
                             (unsigned long long)f20, (unsigned long long)f30);
                    if (0) log_write(lb);
                }
                uint64_t lvl = 0, lvt = 0;
                if (!cg_read(o + 0x30, &lvl, 8) || !yh_heap_norm(lvl, &lvl)) continue;
                if (!cg_read(lvl, &lvt, 8) || !yh_in_text_pac(lvt)) continue;
                nLvl++;
                nWc++;
                if (yh_world_check(o, &lvl)) {
                    hits++;
                    uint64_t f10 = 0, f18 = 0, f20 = 0, f38 = 0, f98 = 0, fa0 = 0, f1c0 = 0;
                    cg_read(o + 0x10, &f10, 8);
                    cg_read(o + 0x18, &f18, 8);
                    cg_read(o + 0x20, &f20, 8);
                    cg_read(o + 0x38, &f38, 8);
                    cg_read(o + 0x98, &f98, 8);
                    cg_read(o + 0xA0, &fa0, 8);
                    cg_read(o + 0x1C0, &f1c0, 8);
                    snprintf(lb, sizeof(lb), "[World候选] #%d o=%#llx lvl=%#llx cls=%#llx name=%#llx out=%#llx nd=%#llx 98=%#llx A0=%#llx 1C0=%#llx\n",
                             hits, (unsigned long long)o, (unsigned long long)lvl,
                             (unsigned long long)f10, (unsigned long long)f18,
                             (unsigned long long)f20, (unsigned long long)f38,
                             (unsigned long long)f98, (unsigned long long)fa0,
                             (unsigned long long)f1c0);
                    if (0) log_write(lb);
                    if (!found) { found = o; if (lvlOut) *lvlOut = lvl; }
                    if (hits >= 12) break;
                }
            }
            if (hits >= 12) break;
        }
        if (hits >= 12) break;
    }
    free(items);
    if (scannedOut) *scannedOut = scanned;
    snprintf(lb, sizeof(lb), "[对象数组] 扫了 %u 个对象 vt通过=%llu level通过=%llu world检查=%llu 命中=%#llx\n",
             scanned, (unsigned long long)nVt, (unsigned long long)nLvl,
             (unsigned long long)nWc, (unsigned long long)found);
    log_write(lb);
    return found;
}

// 兜底：直接扫目标 __DATA 段里的全局指针，找通过 UWorld 结构自校验的对象
static uint64_t yh_world_from_dataseg(uint64_t *lvlOut, uint64_t *slotOut)
{
    if (!g_data_lo || !g_data_hi || g_data_hi <= g_data_lo) return 0;
    uint64_t span = g_data_hi - g_data_lo;
    uint32_t pages = (uint32_t)((span + YHPAGE - 1) / YHPAGE);
    if (pages > 4000) pages = 4000;
    uint8_t *pg = malloc((size_t)YHPAGE);
    if (!pg) return 0;

    uint64_t heapPtrs = 0, vtOk = 0, clsOk = 0, lvlPtr = 0, lvlOk = 0, wc = 0;
    int sampleVt = 0, sampleCls = 0;
    uint64_t found = 0;
    char lb[240];
    snprintf(lb, sizeof(lb), "[全局扫描] 开始 页=%u 范围=%#llx-%#llx\n",
             pages, (unsigned long long)g_data_lo, (unsigned long long)g_data_hi);
    log_write(lb);
    for (uint32_t p = 0; p < pages && !found; p++) {
        if ((p % 200) == 0) {
            snprintf(lb, sizeof(lb), "[全局扫描] 进度 %u/%u 堆指针=%llu vt通过=%llu cls通过=%llu level通过=%llu world检查=%llu\n",
                     p, pages, (unsigned long long)heapPtrs, (unsigned long long)vtOk,
                     (unsigned long long)clsOk, (unsigned long long)lvlOk, (unsigned long long)wc);
            log_write(lb);
        }
        uint64_t addr = g_data_lo + (uint64_t)p * YHPAGE;
        uint64_t len = g_data_hi - addr;
        if (len > YHPAGE) len = YHPAGE;
        if (!cg_read(addr, pg, len)) continue;
        if ((p % 200) == 0) {
            snprintf(lb, sizeof(lb), "[全局扫描] 页%u 页头=%#llx,%#llx,%#llx,%#llx\n", p,
                     (unsigned long long)yle64(pg), (unsigned long long)yle64(pg + 8),
                     (unsigned long long)yle64(pg + 16), (unsigned long long)yle64(pg + 24));
            log_write(lb);
        }
        for (uint64_t off = 0; off + 8 <= len; off += 8) {
            uint64_t v = yle64(pg + off);
            if (!v || (v & 7)) continue;
            // 排除 __DATA 段内的地址（那些是指向数据/字符串的指针，不是堆对象）
            if (!(v > g_data_hi && v < 0x1000000000ULL)) continue;
            heapPtrs++;
            uint64_t vt = 0;
            if (!cg_read(v, &vt, 8) || !yh_in_text_pac(vt)) continue;
            vtOk++;
            if (sampleVt < 6) {
                sampleVt++;
                uint64_t f10 = 0, f18 = 0, f20 = 0, f30 = 0;
                cg_read(v + 0x10, &f10, 8);
                cg_read(v + 0x18, &f18, 8);
                cg_read(v + 0x20, &f20, 8);
                cg_read(v + 0x30, &f30, 8);
                snprintf(lb, sizeof(lb), "[样本vt] v=%#llx vt=%#llx +10=%#llx +18=%#llx +20=%#llx +30=%#llx\n",
                         (unsigned long long)v, (unsigned long long)vt,
                         (unsigned long long)f10, (unsigned long long)f18,
                         (unsigned long long)f20, (unsigned long long)f30);
                log_write(lb);
            }
            // UObject 特征：+0x10 是 ClassPrivate（堆指针，其首 8 字节 vtable 在 __TEXT）
            uint64_t cls = 0, cvt = 0;
            if (cg_read(v + 0x10, &cls, 8) && yh_heap_norm(cls, &cls) &&
                cg_read(cls, &cvt, 8) && yh_in_text_pac(cvt)) {
                clsOk++;
                if (sampleCls < 4) {
                    sampleCls++;
                    snprintf(lb, sizeof(lb), "[样本类] v=%#llx cls=%#llx cvt=%#llx\n",
                             (unsigned long long)v, (unsigned long long)cls, (unsigned long long)cvt);
                    log_write(lb);
                }
            }
            uint64_t lvl = 0, lvt = 0;
            if (!cg_read(v + 0x30, &lvl, 8) || !yh_heap_norm(lvl, &lvl)) continue;
            lvlPtr++;
            if (!cg_read(lvl, &lvt, 8) || !yh_in_text_pac(lvt)) continue;
            lvlOk++;
            wc++;
            if (yh_world_check(v, &lvl)) {
                found = v;
                if (lvlOut) *lvlOut = lvl;
                if (slotOut) *slotOut = addr + off;
                break;
            }
        }
    }
    snprintf(lb, sizeof(lb), "[全局扫描] 页=%u 堆指针=%llu vt通过=%llu cls通过=%llu level指针=%llu level通过=%llu world检查=%llu 命中=%#llx\n",
             pages, (unsigned long long)heapPtrs, (unsigned long long)vtOk,
             (unsigned long long)clsOk, (unsigned long long)lvlPtr,
             (unsigned long long)lvlOk, (unsigned long long)wc,
             (unsigned long long)found);
    log_write(lb);
    free(pg);
    return found;
}

// UEngine 里的 TArray<FWorldContext>，元素里第一段（0x0~0xD0）有 UWorld*
// FWorldContext 大小 0x288（SDK），World 指针落在元素前 0xD0
static uint64_t yh_world_from_engine(uint64_t engine, uint64_t *wctxOut, uint32_t *offOut, uint32_t *slotOut)
{
    uint8_t buf[0x3000];
    if (!cg_read(engine, buf, sizeof(buf))) return 0;

    for (uint32_t o = 0; o + 16 <= sizeof(buf); o += 8) {
        uint64_t p = yle64(buf + o);
        uint32_t num = yle32(buf + o + 8);
        uint32_t cap = yle32(buf + o + 12);
        if (!yh_is_heap(p) || num == 0 || num > 8 || cap < num || cap > 64) continue;

        const uint32_t stride = 0x288;
        uint32_t want = num * stride;
        if (want > 0x2000) continue;
        uint8_t arr[0x2000];
        if (!cg_read(p, arr, want)) continue;

        for (uint32_t e = 0; e < num; e++) {
            const uint8_t *el = arr + e * stride;
            for (uint32_t s = 0; s + 8 <= 0xD0; s += 8) {
                uint64_t v = yle64(el + s);
                uint64_t lvl = 0;
                if (!yh_is_heap(v)) continue;
                if (!yh_world_check(v, &lvl)) continue;
                if (wctxOut) *wctxOut = p + e * stride;
                if (offOut) *offOut = o;
                if (slotOut) *slotOut = s;
                return v;
            }
        }
    }
    return 0;
}

// 已知 world，反查它落在哪个 WorldContext 元素里（要拿到 GameInstance 才能走相机链）
static uint64_t yh_wctx_for_world(uint64_t engine, uint64_t world, uint64_t *wctxOut,
                                  uint32_t *offOut, uint32_t *slotOut)
{
    uint8_t buf[0x3000];
    if (!cg_read(engine, buf, sizeof(buf))) return 0;

    for (uint32_t o = 0; o + 16 <= sizeof(buf); o += 8) {
        uint64_t p = yle64(buf + o);
        uint32_t num = yle32(buf + o + 8);
        uint32_t cap = yle32(buf + o + 12);
        if (!yh_is_heap(p) || num == 0 || num > 8 || cap < num || cap > 64) continue;

        const uint32_t stride = 0x288;
        uint32_t want = num * stride;
        if (want > 0x2000) continue;
        uint8_t arr[0x2000];
        if (!cg_read(p, arr, want)) continue;

        for (uint32_t e = 0; e < num; e++) {
            const uint8_t *el = arr + e * stride;
            for (uint32_t s = 0; s + 8 <= 0xD0; s += 8) {
                if (yle64(el + s) != world) continue;
                if (wctxOut) *wctxOut = p + e * stride;
                if (offOut) *offOut = o;
                if (slotOut) *slotOut = s;
                return world;
            }
        }
    }
    return 0;
}

// TArray<AActor*> 头部检验：{ptr, cnt(4), cap(4)}，并确认前几个元素是 UObject
static int yh_obj_array_header(uint64_t addr, uint64_t *arrOut, uint32_t *cntOut)
{
    uint64_t arr = 0;
    uint32_t cnt = 0, cap = 0;
    if (!cg_read(addr, &arr, 8)) return 0;
    if (!cg_read(addr + 8, &cnt, 4)) return 0;
    if (!cg_read(addr + 12, &cap, 4)) return 0;
    if (!yh_is_heap(arr) || cnt < 2 || cnt > 4096) return 0;
    (void)cap;   // 1.25 SDK 的 ActorsArray 头部只确认 ptr+count，容量字段不保证
    uint64_t h[4] = {0};
    uint32_t n = cnt < 4 ? cnt : 4;
    if (!cg_read(arr, h, (uint64_t)n * 8)) return 0;
    int good = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (h[i] && yh_obj_ok(h[i])) good++;
    }
    if (good < 2) return 0;
    if (arrOut) *arrOut = arr;
    if (cntOut) *cntOut = cnt;
    return 1;
}

// 1.25 SDK 的 NetDriver->ActorsArray：元素是 0x10 字节条目，条目首 qword 是指针 entry，
// actor = *(entry + 0x48)
static int yh_actor_entry_header(uint64_t addr, uint64_t *arrOut, uint32_t *cntOut)
{
    uint64_t arr = 0;
    uint32_t cnt = 0;
    if (!cg_read(addr, &arr, 8) || !yh_is_heap(arr)) return 0;
    if (!cg_read(addr + 8, &cnt, 4) || cnt < 2 || cnt > 4096) return 0;
    int good = 0;
    int probe = cnt < 4 ? cnt : 4;
    for (int i = 0; i < probe; i++) {
        uint64_t e = 0, act = 0;
        if (!cg_read(arr + (uint64_t)i * 0x10, &e, 8) || !yh_is_heap(e)) continue;
        if (!cg_read(e + 0x48, &act, 8) || !yh_obj_ok(act)) continue;
        good++;
    }
    if (good < 2) return 0;
    if (arrOut) *arrOut = arr;
    if (cntOut) *cntOut = cnt;
    return 1;
}

// ULevel::Actors 在 SDK 里被并进 Pad_0x28[0x90]，按 TArray 特征从 0x28 往后试
static int yh_actors_from_level(uint64_t level, uint32_t *outOff, uint64_t *outPtr, uint32_t *outCnt)
{
    int nearLog = 0;
    int found = 0;
    uint32_t bestOff = 0, bestCnt = 0;
    uint64_t bestPtr = 0;
    for (uint32_t o = 0x28; o <= 0x1200; o += 8) {
        uint64_t ptr = 0;
        uint32_t cnt = 0, cap = 0;
        uint64_t head[8] = {0};
        if (!cg_read(level + o, &ptr, 8)) continue;
        if (!cg_read(level + o + 8, &cnt, 4)) continue;
        if (!cg_read(level + o + 12, &cap, 4)) continue;
        if (!yh_is_heap(ptr) || cnt == 0 || cnt > 4096) continue;
        uint32_t probe = cnt < 8 ? cnt : 8;
        if (!cg_read(ptr, head, (uint64_t)probe * 8)) {
            if (nearLog < 12) {
                nearLog++;
                char nb[200];
                snprintf(nb, sizeof(nb), "[LdArray] +%#x ptr=%#llx cnt=%u 头读失败\n",
                         o, (unsigned long long)ptr, cnt);
                log_write(nb);
            }
            continue;
        }
        int good = 0;
        for (uint32_t i = 0; i < probe; i++) {
            if (head[i] && yh_obj_ok(head[i])) good++;
        }
        if (nearLog < 12) {
            nearLog++;
            char nb[220];
            uint64_t hcls = 0, hname = 0;
            if (head[0]) { cg_read(head[0] + 0x10, &hcls, 8); cg_read(head[0] + 0x18, &hname, 8); }
            snprintf(nb, sizeof(nb), "[LdArray] +%#x ptr=%#llx cnt=%u good=%d head0=%#llx cls=%#llx name=%#llx\n",
                     o, (unsigned long long)ptr, cnt, good, (unsigned long long)head[0],
                     (unsigned long long)hcls, (unsigned long long)hname);
            log_write(nb);
        }
        if (good < 1) {
            if (cnt >= 5) {
                uint64_t raw[8] = {0};
                if (cg_read(ptr, raw, sizeof(raw))) {
                    char rb[320];
                    snprintf(rb, sizeof(rb), "[LdRaw] +%#x: %#llx %#llx %#llx %#llx %#llx %#llx %#llx %#llx\n",
                             o, (unsigned long long)raw[0], (unsigned long long)raw[1],
                             (unsigned long long)raw[2], (unsigned long long)raw[3],
                             (unsigned long long)raw[4], (unsigned long long)raw[5],
                             (unsigned long long)raw[6], (unsigned long long)raw[7]);
                    log_write(rb);
                }
            }
            continue;
        }
        // 记下 count 最大的那个候选（真 Actors 数组元素应该最多）
        if (!found || cnt > bestCnt) { found = 1; bestOff = o; bestPtr = ptr; bestCnt = cnt; }
    }
    if (found) {
        *outOff = bestOff;
        *outPtr = bestPtr;
        *outCnt = bestCnt;
        return 1;
    }
    return 0;
}

// 把 UObjectArray 里所有对象按类指针分组统计，打印数量最多的类
static void yh_class_histogram(uint64_t t)
{
    uint64_t chunks = 0; uint32_t num = 0;
    if (!yh_tuobj_info(t, &chunks, &num)) return;
    const uint32_t per = 0x10000, batch = 256;
    const uint64_t itemSize = 0x18;
    uint8_t *items = malloc((size_t)batch * itemSize);
    if (!items) return;
    enum { MAXC = 4096 };
    static uint64_t clsArr[MAXC];
    static uint32_t cntArr[MAXC];
    static uint64_t sampArr[MAXC];
    int n = 0;
    uint32_t scanned = 0;
    for (uint32_t c = 0; (uint64_t)c * per < num; c++) {
        uint64_t chunkPtr = 0;
        if (!cg_read(chunks + (uint64_t)c * 8, &chunkPtr, 8)) break;
        chunkPtr = yh_norm_ptr(chunkPtr);
        if (!yh_is_heap(chunkPtr)) break;
        uint32_t remain = num - c * per;
        uint32_t cnt = remain < per ? remain : per;
        for (uint32_t i = 0; i < cnt; i += batch) {
            uint32_t nn = cnt - i < batch ? cnt - i : batch;
            if (!cg_read(chunkPtr + (uint64_t)i * itemSize, items, (uint64_t)nn * itemSize)) break;
            for (uint32_t j = 0; j < nn; j++) {
                uint64_t o = yle64(items + (size_t)j * itemSize);
                scanned++;
                if (!o) continue;
                if (!yh_is_heap(o)) { uint64_t ox = yh_norm_ptr(o); o = yh_is_heap(ox) ? ox : 0; }
                if (!o) continue;
                uint64_t cls = 0;
                if (!cg_read(o + 0x10, &cls, 8)) continue;
                int k;
                for (k = 0; k < n; k++) if (clsArr[k] == cls) break;
                if (k == n) {
                    if (n >= MAXC) continue;
                    clsArr[n] = cls; cntArr[n] = 0; sampArr[n] = o; n++;
                }
                cntArr[k]++;
            }
        }
    }
    free(items);
    int ord[20];
    static uint8_t used[MAXC];
    memset(used, 0, sizeof(used));
    int m = 0;
    while (m < 20) {
        int best = -1;
        for (int k = 0; k < n; k++) {
            if (used[k]) continue;
            if (best < 0 || cntArr[k] > cntArr[best]) best = k;
        }
        if (best < 0 || cntArr[best] == 0) break;
        used[best] = 1; ord[m++] = best;
    }
    char lb[256];
    snprintf(lb, sizeof(lb), "[类榜] 对象=%u 类数=%d 打印前 %d\n", scanned, n, m);
    log_write(lb);
    for (int i = 0; i < m; i++) {
        int k = ord[i];
        uint64_t f30 = 0; cg_read(sampArr[k] + 0x30, &f30, 8);
        snprintf(lb, sizeof(lb), "[类榜] %d) cls=%#llx 数量=%u 样本=%#llx +30=%#llx\n",
                 i, (unsigned long long)clsArr[k], cntArr[k],
                 (unsigned long long)sampArr[k], (unsigned long long)f30);
        log_write(lb);
    }
    if (n >= MAXC) {
        snprintf(lb, sizeof(lb), "[类榜] 警告：类表已满 %d（还有类没统计到）\n", MAXC);
        log_write(lb);
    }
    // 数量 2~30 的小类（10 个机器人那种群组应该在里），顺带看看样本对象 +0x28~0x48 的字段
    int m2 = 0;
    for (int k = 0; k < n && m2 < 24; k++) {
        if (cntArr[k] < 2 || cntArr[k] > 30) continue;
        m2++;
        uint64_t s = sampArr[k];
        uint64_t q[5] = {0};
        cg_read(s + 0x28, q, sizeof(q));
        snprintf(lb, sizeof(lb), "[类榜小] cls=%#llx 数量=%u 样本=%#llx +28=%#llx +30=%#llx +38=%#llx +40=%#llx +48=%#llx\n",
                 (unsigned long long)clsArr[k], cntArr[k], (unsigned long long)s,
                 (unsigned long long)q[0], (unsigned long long)q[1],
                 (unsigned long long)q[2], (unsigned long long)q[3], (unsigned long long)q[4]);
        log_write(lb);
    }
    // 数量 10 / 11 的类，把样本对象前 0x100 字节整个 dump 出来（找坐标 float 三元组）
    int m3 = 0;
    for (int k = 0; k < n && m3 < 6; k++) {
        if (cntArr[k] != 10 && cntArr[k] != 11) continue;
        m3++;
        uint64_t s = sampArr[k];
        snprintf(lb, sizeof(lb), "[类10] cls=%#llx 数量=%u 样本=%#llx\n",
                 (unsigned long long)clsArr[k], cntArr[k], (unsigned long long)s);
        log_write(lb);
        uint64_t d[32] = {0};
        if (cg_read(s, d, sizeof(d))) {
            for (int i = 0; i < 32; i += 4) {
                snprintf(lb, sizeof(lb), "[类10] +%02x: %#llx %#llx %#llx %#llx\n", i * 8,
                         (unsigned long long)d[i], (unsigned long long)d[i + 1],
                         (unsigned long long)d[i + 2], (unsigned long long)d[i + 3]);
                log_write(lb);
            }
        }
    }
}

// 找出所有和 world 同类的对象（其它 World 实例），打印各自关键字段
static void yh_world_siblings(uint64_t t, uint64_t worldCls)
{
    uint64_t chunks = 0; uint32_t num = 0;
    if (!yh_tuobj_info(t, &chunks, &num)) return;
    const uint32_t per = 0x10000, batch = 256;
    const uint64_t itemSize = 0x18;
    uint8_t *items = malloc((size_t)batch * itemSize);
    if (!items) return;
    int cnt = 0;
    char lb[280];
    for (uint32_t c = 0; (uint64_t)c * per < num; c++) {
        uint64_t chunkPtr = 0;
        if (!cg_read(chunks + (uint64_t)c * 8, &chunkPtr, 8)) break;
        chunkPtr = yh_norm_ptr(chunkPtr);
        if (!yh_is_heap(chunkPtr)) break;
        uint32_t remain = num - c * per;
        uint32_t cn = remain < per ? remain : per;
        for (uint32_t i = 0; i < cn; i += batch) {
            uint32_t nn = cn - i < batch ? cn - i : batch;
            if (!cg_read(chunkPtr + (uint64_t)i * itemSize, items, (uint64_t)nn * itemSize)) break;
            for (uint32_t j = 0; j < nn; j++) {
                uint64_t o = yle64(items + (size_t)j * itemSize);
                if (!o || !yh_is_heap(o)) continue;
                uint64_t cls = 0;
                if (!cg_read(o + 0x10, &cls, 8) || cls != worldCls) continue;
                cnt++;
                if (cnt <= 12) {
                    uint64_t f30 = 0, f38 = 0, f40 = 0, f48 = 0, f98 = 0, fa0 = 0, f1c0 = 0;
                    cg_read(o + 0x30, &f30, 8);
                    cg_read(o + 0x38, &f38, 8);
                    cg_read(o + 0x40, &f40, 8);
                    cg_read(o + 0x48, &f48, 8);
                    cg_read(o + 0x98, &f98, 8);
                    cg_read(o + 0xA0, &fa0, 8);
                    cg_read(o + 0x1C0, &f1c0, 8);
                    snprintf(lb, sizeof(lb), "[世界群] #%d o=%#llx +30=%#llx +38=%#llx +40=%#llx +48=%#llx 98=%#llx A0=%#llx 1C0=%#llx\n",
                             cnt, (unsigned long long)o, (unsigned long long)f30,
                             (unsigned long long)f38, (unsigned long long)f40, (unsigned long long)f48,
                             (unsigned long long)f98, (unsigned long long)fa0, (unsigned long long)f1c0);
                    log_write(lb);
                }
            }
        }
    }
    free(items);
    snprintf(lb, sizeof(lb), "[世界群] 同类世界共 %d 个\n", cnt);
    log_write(lb);
}

// 找出所有和 level 同类的对象，把每个实例前 0x100 字节 dump 出来
static void yh_level_instances(uint64_t t, uint64_t levelCls)
{
    uint64_t chunks = 0; uint32_t num = 0;
    if (!yh_tuobj_info(t, &chunks, &num)) return;
    const uint32_t per = 0x10000, batch = 256;
    const uint64_t itemSize = 0x18;
    uint8_t *items = malloc((size_t)batch * itemSize);
    if (!items) return;
    int cnt = 0;
    char lb[280];
    for (uint32_t c = 0; (uint64_t)c * per < num; c++) {
        uint64_t chunkPtr = 0;
        if (!cg_read(chunks + (uint64_t)c * 8, &chunkPtr, 8)) break;
        chunkPtr = yh_norm_ptr(chunkPtr);
        if (!yh_is_heap(chunkPtr)) break;
        uint32_t remain = num - c * per;
        uint32_t cn = remain < per ? remain : per;
        for (uint32_t i = 0; i < cn; i += batch) {
            uint32_t nn = cn - i < batch ? cn - i : batch;
            if (!cg_read(chunkPtr + (uint64_t)i * itemSize, items, (uint64_t)nn * itemSize)) break;
            for (uint32_t j = 0; j < nn; j++) {
                uint64_t o = yle64(items + (size_t)j * itemSize);
                if (!o || !yh_is_heap(o)) continue;
                uint64_t cls = 0;
                if (!cg_read(o + 0x10, &cls, 8) || cls != levelCls) continue;
                cnt++;
                if (cnt <= 3) {
                    snprintf(lb, sizeof(lb), "[级群] #%d o=%#llx\n", cnt, (unsigned long long)o);
                    log_write(lb);
                    uint64_t d[32] = {0};
                    if (cg_read(o, d, sizeof(d))) {
                        for (int i2 = 0; i2 < 32; i2 += 4) {
                            snprintf(lb, sizeof(lb), "[级群] +%02x: %#llx %#llx %#llx %#llx\n", i2 * 8,
                                     (unsigned long long)d[i2], (unsigned long long)d[i2 + 1],
                                     (unsigned long long)d[i2 + 2], (unsigned long long)d[i2 + 3]);
                            log_write(lb);
                        }
                    }
                }
            }
        }
    }
    free(items);
    snprintf(lb, sizeof(lb), "[级群] 同类级共 %d 个\n", cnt);
    log_write(lb);
}

// 在堆区扫描“连续一串 heap 指针且这些对象的 class 相同”的数组（找 Actors 这类列表）
static void yh_check_ptr_run(uint64_t start, int len)
{
    uint64_t v[8] = {0};
    int n = len < 8 ? len : 8;
    if (!cg_read(start, v, (uint64_t)n * 8)) return;
    uint64_t c0 = 0, c1 = 0;
    if (!cg_read(v[0] + 0x10, &c0, 8)) return;
    if (!cg_read(v[1] + 0x10, &c1, 8)) return;
    if (c0 != c1 || !yh_is_heap(c0)) return;
    char lb[260];
    snprintf(lb, sizeof(lb), "[数组] @%#llx len=%d cls=%#llx e0=%#llx e1=%#llx e2=%#llx\n",
             (unsigned long long)start, len, (unsigned long long)c0,
             (unsigned long long)v[0], (unsigned long long)v[1], (unsigned long long)v[2]);
    log_write(lb);
}

static void yh_scan_ptrs(uint64_t lo, uint64_t hi)
{
    const uint32_t chunk = 0x40000;   // 256KB 一段
    uint8_t *buf = malloc(chunk);
    if (!buf) return;
    int found = 0;
    uint64_t runStart = 0;
    int runLen = 0;
    for (uint64_t a = lo; a + chunk <= hi && found < 12; a += chunk) {
        if (!cg_read(a, buf, chunk)) { runLen = 0; continue; }
        for (uint32_t i = 0; i + 8 <= chunk; i += 8) {
            uint64_t v = yle64(buf + i);
            if (v >= 0x100000000ULL && v < 0x4000000000ULL && (v & 7) == 0) {
                if (runLen == 0) runStart = a + i;
                runLen++;
            } else {
                if (runLen >= 4) { yh_check_ptr_run(runStart, runLen); found++; }
                runLen = 0;
            }
        }
    }
    if (runLen >= 4) { yh_check_ptr_run(runStart, runLen); found++; }
    free(buf);
    char lb[128];
    snprintf(lb, sizeof(lb), "[数组] 扫完 %#llx-%#llx 候选=%d\n", (unsigned long long)lo, (unsigned long long)hi, found);
    log_write(lb);
}

// 对 119739 个对象挨个看：对象里有没有哪个 TArray 字段（ptr,cnt）指向“元素全是同一类对象”的数组
static void yh_scan_obj_arrays(uint64_t t)
{
    uint64_t chunks = 0; uint32_t num = 0;
    if (!yh_tuobj_info(t, &chunks, &num)) return;
    const uint32_t per = 0x10000, batch = 256;
    const uint64_t itemSize = 0x18;
    uint8_t *items = malloc((size_t)batch * itemSize);
    uint8_t *ob = malloc(0x200);
    if (!items || !ob) { free(items); free(ob); return; }
    int hits = 0;
    char lb[300];
    for (uint32_t c = 0; (uint64_t)c * per < num; c++) {
        uint64_t chunkPtr = 0;
        if (!cg_read(chunks + (uint64_t)c * 8, &chunkPtr, 8)) break;
        chunkPtr = yh_norm_ptr(chunkPtr);
        if (!yh_is_heap(chunkPtr)) break;
        uint32_t remain = num - c * per;
        uint32_t cn = remain < per ? remain : per;
        for (uint32_t i = 0; i < cn; i += batch) {
            uint32_t nn = cn - i < batch ? cn - i : batch;
            if (!cg_read(chunkPtr + (uint64_t)i * itemSize, items, (uint64_t)nn * itemSize)) break;
            for (uint32_t j = 0; j < nn; j++) {
                uint64_t o = yle64(items + (size_t)j * itemSize);
                if (!o || !yh_is_heap(o)) continue;
                if (!cg_read(o, ob, 0x200)) continue;
                for (uint32_t off = 0x28; off + 16 <= 0x200; off += 8) {
                    uint64_t ptr = yle64(ob + off);
                    uint32_t k = 0;
                    memcpy(&k, ob + off + 8, 4);
                    if (k < 3 || k > 64) continue;
                    if (ptr < 0x100000000ULL || ptr >= 0x4000000000ULL || (ptr & 7)) continue;
                    uint64_t ev[8] = {0};
                    uint32_t n = k < 8 ? k : 8;
                    if (!cg_read(ptr, ev, (uint64_t)n * 8)) continue;
                    int good = 0, same = 1;
                    uint64_t cls = 0;
                    for (uint32_t e = 0; e < n; e++) {
                        if (!ev[e] || !yh_obj_ok(ev[e])) continue;
                        uint64_t ec = 0;
                        if (!cg_read(ev[e] + 0x10, &ec, 8)) continue;
                        if (good == 0) cls = ec;
                        else if (ec != cls) same = 0;
                        good++;
                    }
                    if (good >= 3 && same && cls) {
                        hits++;
                        if (hits <= 24) {
                            snprintf(lb, sizeof(lb), "[对象数组2] obj=%#llx off=%#x cnt=%u cls=%#llx data=%#llx e0=%#llx\n",
                                     (unsigned long long)o, off, k, (unsigned long long)cls,
                                     (unsigned long long)ptr, (unsigned long long)ev[0]);
                            log_write(lb);
                        }
                    }
                }
            }
        }
    }
    free(ob); free(items);
    snprintf(lb, sizeof(lb), "[对象数组2] 扫完 共命中 %d\n", hits);
    log_write(lb);
}

#pragma mark 探测主流程

int yh_probe_target(const char *name) {
    (void)name;
    char b[512];

    extern int patch_sandbox_ext(void);
    extern int check_sandbox_var_rw(void);

    log_write("[沙盒] 开始测试沙盒逃逸\n");

    int rc = patch_sandbox_ext();
    snprintf(b, sizeof(b), "[沙盒] patch_sandbox_ext -> %d\n", rc);
    log_write(b);

    int chk = check_sandbox_var_rw();
    snprintf(b, sizeof(b), "[沙盒] sandbox_check(/var rw) -> %d\n", chk);
    log_write(b);

    // 实测：列 /var
    DIR *dv = opendir("/var");
    if (!dv) {
        snprintf(b, sizeof(b), "[沙盒] opendir /var 失败 errno=%d (%s)\n", errno, strerror(errno));
        log_write(b);
        return -1;
    }
    int nv = 0;
    struct dirent *de;
    while ((de = readdir(dv))) nv++;
    closedir(dv);
    snprintf(b, sizeof(b), "[沙盒] /var 可列：%d 项\n", nv);
    log_write(b);

    // 找 codev 的容器
    const char *base = "/var/mobile/Containers/Data/Application";
    DIR *da = opendir(base);
    if (!da) {
        snprintf(b, sizeof(b), "[沙盒] opendir %s 失败 errno=%d\n", base, errno);
        log_write(b);
        return -1;
    }
    int n = 0;
    char found[512] = {0};
    while ((de = readdir(da))) {
        if (de->d_name[0] == '.') continue;
        n++;
        char meta[700];
        snprintf(meta, sizeof(meta), "%s/%s/.com.apple.mobile_container_manager.metadata.plist", base, de->d_name);
        int fd = open(meta, O_RDONLY);
        if (fd < 0) continue;
        char mb[4096];
        ssize_t r = read(fd, mb, sizeof(mb) - 1);
        close(fd);
        if (r <= 0) continue;
        mb[r] = 0;
        if (strstr(mb, "com.tencent.tmgp.codev")) {
            snprintf(found, sizeof(found), "%s/%s", base, de->d_name);
            break;
        }
    }
    closedir(da);
    snprintf(b, sizeof(b), "[沙盒] Data/Application 扫了 %d 个容器，codev=%s\n",
             n, found[0] ? found : "(未找到)");
    log_write(b);

    if (found[0]) {
        char pk[800];
        snprintf(pk, sizeof(pk), "%s/Documents/CodeV/Saved/Paks", found);
        DIR *dp = opendir(pk);
        if (!dp) {
            snprintf(b, sizeof(b), "[沙盒] 打不开 %s errno=%d\n", pk, errno);
            log_write(b);
        } else {
            int np = 0;
            struct dirent *pe;
            while ((pe = readdir(dp))) {
                if (pe->d_name[0] == '.') continue;
                np++;
                if (np <= 12) {
                    char f2[1000];
                    struct stat st;
                    snprintf(f2, sizeof(f2), "%s/%s", pk, pe->d_name);
                    if (stat(f2, &st) == 0)
                        snprintf(b, sizeof(b), "[沙盒] pak: %s  size=%lld  mtime=%ld\n",
                                 pe->d_name, (long long)st.st_size, (long)st.st_mtime);
                    else
                        snprintf(b, sizeof(b), "[沙盒] pak: %s (stat 失败)\n", pe->d_name);
                    log_write(b);
                }
            }
            closedir(dp);
            snprintf(b, sizeof(b), "[沙盒] Paks 目录共 %d 个文件\n", np);
            log_write(b);
        }
    }
    return 0;
}

// 找 codev 的 Data 容器（读 metadata.plist 里的 bundle id）
static int yh_find_codev_container(char *out, size_t outsz)
{
    const char *base = "/var/mobile/Containers/Data/Application";
    DIR *da = opendir(base);
    if (!da) return -1;
    struct dirent *de;
    int ok = 0;
    while ((de = readdir(da))) {
        if (de->d_name[0] == '.') continue;
        char meta[700];
        snprintf(meta, sizeof(meta), "%s/%s/.com.apple.mobile_container_manager.metadata.plist", base, de->d_name);
        int fd = open(meta, O_RDONLY);
        if (fd < 0) continue;
        char mb[4096];
        ssize_t r = read(fd, mb, sizeof(mb) - 1);
        close(fd);
        if (r <= 0) continue;
        mb[r] = 0;
        if (strstr(mb, "com.tencent.tmgp.codev")) {
            snprintf(out, outsz, "%s/%s", base, de->d_name);
            ok = 1;
            break;
        }
    }
    closedir(da);
    return ok ? 0 : -1;
}

// useEsp=1 写内透 pak；useEsp=0 写回原厂 pak（都写到同一个目标文件）
int yh_pak_apply(int useEsp)
{
    char b[512];
    extern int patch_sandbox_ext(void);
    extern int check_sandbox_var_rw(void);

    if (check_sandbox_var_rw() != 0) {
        patch_sandbox_ext();
    }
    int chk = check_sandbox_var_rw();
    if (chk != 0) {
        log_write("[沙盒] 逃逸失败\n");
        return -1;
    }

    char cont[512] = {0};
    if (yh_find_codev_container(cont, sizeof(cont)) != 0) {
        log_write("[文件] 没找到 codev 容器\n");
        return -2;
    }

    char target[800];
    snprintf(target, sizeof(target), "%s/Documents/CodeV/Saved/Paks/patch_1.26.0.3670_game_No3.ios.pak", cont);

    NSString *res = useEsp ? @"pak_esp" : @"pak_orig";
    NSString *src = [[NSBundle mainBundle] pathForResource:res ofType:@"pak"];
    if (!src) {
        log_write("[文件] 缺少内置 pak\n");
        return -3;
    }
    NSData *data = [NSData dataWithContentsOfFile:src];
    if (!data || data.length == 0) {
        log_write("[文件] 读内置 pak 失败\n");
        return -4;
    }

    BOOL ok = [data writeToFile:[NSString stringWithUTF8String:target] atomically:NO];
    if (!ok) {
        snprintf(b, sizeof(b), "[文件] 写入失败 errno=%d\n", errno);
        log_write(b);
        return -5;
    }

    // 时间改回原厂下发时间 2026-12-15 12:37:03 (CST) = 1797309423
    struct timespec ts[2];
    ts[0].tv_sec = 1797309423; ts[0].tv_nsec = 0;
    ts[1].tv_sec = 1797309423; ts[1].tv_nsec = 0;
    utimensat(AT_FDCWD, target, ts, 0);
    chmod(target, 0644);

    struct stat st;
    if (stat(target, &st) == 0) {
        snprintf(b, sizeof(b), "[文件] %s OK  size=%lld  mtime=%ld\n",
                 useEsp ? "内透" : "原厂", (long long)st.st_size, (long)st.st_mtime);
        log_write(b);
        return 0;
    }
    log_write("[文件] 校验失败\n");
    return -6;
}


// ================= 扫 pak AES key =================
static uint8_t yh_sbox[256], yh_isbox[256];
static int yh_aes_inited = 0;

static inline uint8_t yh_xtime(uint8_t a) { return (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1B : 0)); }
static inline uint8_t yh_gmul(uint8_t a, uint8_t b) { uint8_t r = 0; while (b) { if (b & 1) r ^= a; a = yh_xtime(a); b >>= 1; } return r; }

static void yh_aes_init(void) {
    if (yh_aes_inited) return;
    uint8_t p = 1, q = 1;
    do {
        p = (uint8_t)(p ^ yh_xtime(p));
        q ^= (uint8_t)(q << 1);
        q ^= (uint8_t)(q << 2);
        q ^= (uint8_t)(q << 4);
        q ^= (q & 0x80) ? 0x09 : 0;
        uint8_t x = (uint8_t)(q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4)));
        yh_sbox[p] = (uint8_t)(x ^ 0x63);
    } while (p != 1);
    yh_sbox[0] = 0x63;
    for (int i = 0; i < 256; i++) yh_isbox[yh_sbox[i]] = (uint8_t)i;
    yh_aes_inited = 1;
}

static void yh_aes_expand256(const uint8_t *key, uint8_t *rk) {
    memcpy(rk, key, 32);
    int i = 8; uint8_t rcon = 1;
    while (i < 60) {
        uint8_t tw[4];
        memcpy(tw, rk + (i - 1) * 4, 4);
        if (i % 8 == 0) {
            uint8_t tmp = tw[0]; tw[0] = tw[1]; tw[1] = tw[2]; tw[2] = tw[3]; tw[3] = tmp;
            for (int j = 0; j < 4; j++) tw[j] = yh_sbox[tw[j]];
            tw[0] ^= rcon;
            rcon = yh_xtime(rcon);
        } else if (i % 8 == 4) {
            for (int j = 0; j < 4; j++) tw[j] = yh_sbox[tw[j]];
        }
        for (int j = 0; j < 4; j++) rk[i * 4 + j] = (uint8_t)(rk[(i - 8) * 4 + j] ^ tw[j]);
        i++;
    }
}

static void yh_aes256_dec(const uint8_t *rk, const uint8_t *in, uint8_t *out) {
    uint8_t s[16], t[16];
    memcpy(s, in, 16);
    for (int i = 0; i < 16; i++) s[i] ^= rk[14 * 16 + i];
    for (int round = 13; round >= 1; round--) {
        for (int r = 0; r < 4; r++)
            for (int c = 0; c < 4; c++)
                t[4 * c + r] = s[4 * ((c - r) & 3) + r];
        memcpy(s, t, 16);
        for (int i = 0; i < 16; i++) s[i] = yh_isbox[s[i]];
        for (int i = 0; i < 16; i++) s[i] ^= rk[round * 16 + i];
        for (int c = 0; c < 4; c++) {
            uint8_t a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
            s[4 * c]     = yh_gmul(a0, 14) ^ yh_gmul(a1, 11) ^ yh_gmul(a2, 13) ^ yh_gmul(a3, 9);
            s[4 * c + 1] = yh_gmul(a0, 9)  ^ yh_gmul(a1, 14) ^ yh_gmul(a2, 11) ^ yh_gmul(a3, 13);
            s[4 * c + 2] = yh_gmul(a0, 13) ^ yh_gmul(a1, 9)  ^ yh_gmul(a2, 14) ^ yh_gmul(a3, 11);
            s[4 * c + 3] = yh_gmul(a0, 11) ^ yh_gmul(a1, 13) ^ yh_gmul(a2, 9)  ^ yh_gmul(a3, 14);
        }
    }
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            t[4 * c + r] = s[4 * ((c - r) & 3) + r];
    memcpy(s, t, 16);
    for (int i = 0; i < 16; i++) s[i] = yh_isbox[s[i]];
    for (int i = 0; i < 16; i++) s[i] ^= rk[i];
    memcpy(out, s, 16);
}

// 扫 CodeV 的 __DATA 段，找能解出“16 字节全同”块的 AES-256 key 候选
int yh_scan_key(void)
{
    char lb[320];
    uint64_t proc = proc_find_by_name("CodeV");
    if (!proc || proc == (uint64_t)-1) { log_write("[扫key] 没找到 CodeV 进程\n"); return -1; }
    cg_set_soft_scan();
    if (!cg_open_proc(proc)) { log_write("[扫key] 打开 CodeV 内存失败\n"); return -2; }
    uint64_t base = cg_unity_base();
    if (!base) { log_write("[扫key] base=0\n"); return -3; }

    yh_seg segs[32];
    int ns = yh_parse_macho(base, segs, 32);
    snprintf(lb, sizeof(lb), "[扫key] base=%#llx 段=%d\n", (unsigned long long)base, ns);
    log_write(lb);
    for (int i = 0; i < ns; i++) {
        snprintf(lb, sizeof(lb), "[扫key] 段 %s vm=%#llx size=%#llx\n", segs[i].name,
                 (unsigned long long)segs[i].vmaddr, (unsigned long long)segs[i].vmsize);
        log_write(lb);
    }

    static const uint8_t blk[5][16] = {
        {0x22,0x6d,0x7e,0x8a,0x40,0xa0,0xec,0xdc,0x8a,0x59,0x94,0xd8,0x36,0x59,0xd8,0x62},
        {0x6a,0xf2,0xec,0x15,0xa0,0x76,0x98,0xac,0x71,0xf8,0x27,0x41,0xdd,0xd4,0x47,0xaf},
        {0x04,0x47,0x80,0x35,0x11,0x70,0xe4,0xaf,0x40,0x73,0x2e,0x16,0x37,0x93,0x03,0x1c},
        {0xec,0x62,0x58,0x98,0x55,0x7e,0x39,0xc7,0x6c,0xa8,0xab,0x64,0xdc,0x35,0x70,0x31},
        {0x80,0x9c,0x14,0xed,0x0a,0x16,0x6f,0x2f,0x02,0x9a,0x37,0x96,0x60,0xf5,0x51,0x78}
    };
    yh_aes_init();

    const uint64_t CHUNK = 0x100000;
    uint8_t *buf = malloc(CHUNK);
    if (!buf) return -4;
    int hits = 0;
    for (int si = 0; si < ns && hits < 4; si++) {
        if (strstr(segs[si].name, "DATA") == NULL) continue;
        uint64_t abs = base + (segs[si].vmaddr - 0x100000000ULL);
        uint64_t size = segs[si].vmsize;
        for (uint64_t off = 0; off + 32 <= size && hits < 4; off += CHUNK - 32) {
            uint64_t len = size - off < CHUNK ? size - off : CHUNK;
            if (!cg_read(abs + off, buf, len)) continue;
            for (uint64_t i = 0; i + 32 <= len; i += 8) {
                uint8_t rk[240], out[16];
                yh_aes_expand256(buf + i, rk);
                yh_aes256_dec(rk, blk[0], out);
                int same = 1;
                for (int j = 1; j < 16; j++) if (out[j] != out[0]) { same = 0; break; }
                if (!same) continue;
                hits++;
                snprintf(lb, sizeof(lb), "[扫key] 候选 %#llx: ", (unsigned long long)(abs + off + i));
                for (int j = 0; j < 32; j++) {
                    char hx[4];
                    snprintf(hx, sizeof(hx), "%02x", buf[i + j]);
                    strcat(lb, hx);
                }
                log_write(lb);
                break;
            }
        }
    }
    free(buf);
    if (hits == 0) log_write("[扫key] 没找到 key\n");
    return hits ? 0 : -5;
}


#pragma mark - 自动定位 v2（不认旧偏移，结构自校验）

static int g_v2_quiet = 1;
static void v2l(const char *fmt, ...) {
    if (g_v2_quiet) return;
    char b[640];
    va_list ap; va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    char line[700];
    snprintf(line, sizeof(line), "%s\n", b);
    log_write(line);
}

static uint32_t v2r32(const void *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t v2r64(const void *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static void v20_tarr(const char *tag, uint64_t obj)
{
    if (!yh_is_heap(obj)) return;
    for (int q = 0; q + 16 <= 0x600; q += 8) {
        uint64_t p = 0; uint32_t cnt = 0, cap = 0;
        if (!cg_read(obj + q, &p, 8)) break;
        cg_read(obj + q + 8, &cnt, 4); cg_read(obj + q + 12, &cap, 4);
        if (!yh_is_heap(p) || cnt == 0 || cnt > 5000 || cap < cnt) continue;
        if (cap > cnt * 4 + 64) continue;
        uint64_t e[4] = {0};
        if (!cg_read(p, e, sizeof(e))) continue;
        v2l("[v20] %s+%#x arr=%#llx cnt=%u cap=%u e0=%#llx e1=%#llx e2=%#llx e3=%#llx",
            tag, q, p, cnt, cap, e[0], e[1], e[2], e[3]);
    }
}

int yh_auto_scan(void)
{
    uint64_t base = cg_unity_base();
    if (!base) { v2l("[v2] base=0 还没选进程"); return -1; }

    yh_seg segs[32];
    int ns = yh_parse_macho(base, segs, 32);
    if (ns <= 0) { v2l("[v2] Mach-O 头/段表读失败"); return -2; }

    uint64_t tlo = 0, thi = 0, dlo = 0, dhi = 0;
    for (int i = 0; i < ns; i++) {
        uint64_t s = base + (segs[i].vmaddr - 0x100000000ULL);
        if (!strcmp(segs[i].name, "__TEXT")) { tlo = s; thi = s + segs[i].vmsize; }
        if (!strcmp(segs[i].name, "__DATA")) { dlo = s; dhi = s + segs[i].vmsize; }
    }
    g_img_lo = tlo; g_img_hi = thi; g_data_lo = dlo; g_data_hi = dhi;
    v2l("[v2] base=%#llx TEXT=%#llx-%#llx DATA=%#llx-%#llx", base, tlo, thi, dlo, dhi);
    if (!dlo || dhi <= dlo) { v2l("[v2] 没拿到 __DATA"); return -3; }

    // 这版 __bss 起点 = __DATA+0x1334400；只扫尾部 bss+common（约 4.8MB，约 293 页）
    uint64_t scan_lo = dlo + 0x11bf000ULL, scan_hi = dhi;   // 含 __data + __bss + __common
    uint64_t span = scan_hi - scan_lo;
    const uint64_t PG = 0x4000;
    uint32_t npages = (uint32_t)((span + PG - 1) / PG);
    v2l("[v2] 扫 __bss/__common %#llx-%#llx 共 %u 页", scan_lo, scan_hi, npages);

    uint8_t *buf = malloc(span);
    if (!buf) { v2l("[v2] malloc %llu 失败", (unsigned long long)span); return -4; }
    uint32_t fail = 0;
    for (uint32_t p = 0; p < npages; p++) {
        uint64_t a = scan_lo + (uint64_t)p * PG;
        uint64_t n = scan_hi - a; if (n > PG) n = PG;
        if (!cg_read(a, buf + (uint64_t)p * PG, n)) fail++;
    }
    v2l("[v2] 读段完成 失败页=%u/%u", fail, npages);

    // ---- 1. 找 FUObjectArray：{+0x10 Objects*, +0x20 MaxElements, +0x24 NumElements, +0x28 MaxChunks, +0x2c NumChunks}
    uint64_t bestP = 0, bestChunks = 0; uint32_t bestNum = 0;
    int ncand = 0;
    for (uint64_t o = 0; o + 0x38 <= span; o += 8) {
        uint32_t mx = v2r32(buf + o + 0x20), num = v2r32(buf + o + 0x24);
        if (num < 10000 || num > 4000000) continue;
        if (mx < num || mx > num * 16 + 65536) continue;
        uint32_t maxch = v2r32(buf + o + 0x28), numch = v2r32(buf + o + 0x2c);
        if (numch != ((num + 0xffffu) >> 16)) continue;
        if (maxch != ((mx + 0xffffu) >> 16)) continue;
        uint64_t chunks = v2r64(buf + o + 0x10);
        if (!yh_is_heap(chunks)) continue;
        ncand++;
        v2l("[v2] 候选#%d @%#llx chunks=%#llx max=%u num=%u maxch=%u numch=%u",
            ncand, scan_lo + o, chunks, mx, num, maxch, numch);
        if (!bestP) { bestP = scan_lo + o; bestChunks = chunks; bestNum = num; }
        if (ncand >= 8) break;
    }
    if (!bestP) {
        // 宽松兜底：只看 (num 合理 + 指针像堆 + max>=num)
        int n2 = 0;
        for (uint64_t o = 0; o + 0x30 <= span && n2 < 12; o += 8) {
            uint32_t mx = v2r32(buf + o + 0x20), num = v2r32(buf + o + 0x24);
            if (num < 10000 || num > 4000000 || mx < num || mx > num * 8 + 65536) continue;
            uint64_t chunks = v2r64(buf + o + 0x10);
            if (!yh_is_heap(chunks)) continue;
            n2++;
            v2l("[v2] 宽松候选#%d @%#llx chunks=%#llx max=%u num=%u +28=%#x +2c=%#x",
                n2, scan_lo + o, chunks, mx, num, v2r32(buf + o + 0x28), v2r32(buf + o + 0x2c));
        }
        if (!n2) v2l("[v2] bss 里没找到 FUObjectArray 候选");
        free(buf); return -5;
    }
    v2l("[v2] 取 FUObjectArray @%#llx NumElements=%u", bestP, bestNum);

    // ---- 2.4 扫 bss 里的全局 heap 指针（全量）→ 目标对象头 + World 回指检查
    static uint64_t g_gw_obj = 0, g_gw_slot = 0;
    {
        int gp = 0, gob = 0, gprinted = 0, gworld = 0;
        for (uint64_t o = 0; o + 8 <= span && gp < 200000; o += 8) {
            uint64_t v = v2r64(buf + o);
            if (v < 0x100000000ULL || v >= 0x800000000ULL || (v & 7)) continue;
            gp++;
            uint8_t hb[0x60];
            if (!cg_read(v, hb, sizeof(hb))) continue;
            uint64_t vt = v2r64(hb);
            if (!yh_in_text_pac(vt)) continue;
            uint64_t cls = v2r64(hb + 0x10);
            if (!yh_is_heap(cls)) continue;
            uint64_t cvt = 0;
            if (!cg_read(cls, &cvt, 8) || !yh_in_text_pac(cvt)) continue;
            gob++;
            if (gprinted < 150) {
                gprinted++;
                v2l("[v2] G#%d slot=%#llx -> obj=%#llx cls=%#llx name=%#llx +20=%#llx +30=%#llx +40=%#llx",
                    gprinted, scan_lo + o, v, cls, v2r64(hb + 0x18),
                    v2r64(hb+0x20), v2r64(hb+0x30), v2r64(hb+0x40));
            }
            // World 回指：obj+0x30 → 堆对象，其前 0x100 内有回指 obj 的 qword
            uint64_t lv = v2r64(hb + 0x30);
            uint64_t ln = 0;
            if (yh_heap_norm(lv, &ln)) {
                uint8_t lb[0x100];
                if (cg_read(ln, lb, sizeof(lb))) {
                    for (int q = 0; q + 8 <= 0x100; q += 8) {
                        if (v2r64(lb + q) == v) {
                            gworld++;
                            if (!g_gw_obj) { g_gw_obj = v; g_gw_slot = scan_lo + o; }
                            v2l("[v2] GWORLD? slot=%#llx obj=%#llx cls=%#llx name=%#llx lvl=%#llx back@+%#x",
                                scan_lo + o, v, cls, v2r64(hb + 0x18), ln, q);
                            break;
                        }
                    }
                }
            }
        }
        v2l("[v2] bss 全局指针扫描完 slots=%d 像UObject的=%d 打印=%d GWORLD?=%d", gp, gob, gprinted, gworld);
    }

    // ---- 2.5 落盘快照（离线分析）：v2_bss.bin = 扫的内存区；v2_meta.txt 地址
    {
        NSString *doc = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        if (doc.length) {
            NSString *p1 = [doc stringByAppendingPathComponent:@"v2_bss.bin"];
            FILE *f = fopen(p1.fileSystemRepresentation, "wb");
            if (f) {
                fwrite(buf, 1, (size_t)span, f);
                fclose(f);
                v2l("[v2] 快照 v2_bss.bin 已写 %llu B (scan_lo=%#llx)", (unsigned long long)span, scan_lo);
            } else v2l("[v2] 写 v2_bss.bin 失败");
            // 加密页（0x1015fe000 那 4KB）从内存 dump 出来（内存里是已解密的）
            {
                uint8_t *pg = malloc(0x4000);
                if (pg) {
                    if (cg_read(base + 0x15fd000ULL, pg, 0x3000)) {
                        NSString *p3 = [doc stringByAppendingPathComponent:@"v2_page.bin"];
                        FILE *f3 = fopen(p3.fileSystemRepresentation, "wb");
                        if (f3) { fwrite(pg, 1, 0x3000, f3); fclose(f3);
                            v2l("[v2] 快照 v2_page.bin 已写 12288 B (base+0x15fd000)"); }
                    } else v2l("[v2] 读 base+0x15fd000 失败");
                    free(pg);
                }
            }
            NSString *pm = [doc stringByAppendingPathComponent:@"v2_meta.txt"];
            FILE *fm = fopen(pm.fileSystemRepresentation, "w");
            if (fm) {
                fprintf(fm, "base=%#llx scan_lo=%#llx scan_hi=%#llx span=%llu uoa=%#llx chunks=%#llx num=%u\n",
                        base, scan_lo, scan_hi, span, bestP, bestChunks, bestNum);
                fclose(fm);
            }
        }
    }

    // ---- 2. 验证 chunks[0]
    uint64_t c0 = 0;
    int c0ok = cg_read(bestChunks, &c0, 8) && yh_is_heap(c0);
    v2l("[v2] chunks[0]=%#llx ok=%d", c0, c0ok);
    if (c0ok) {
        // ---- 3. 判 FUObjectItem 步长
        uint8_t *sm = malloc(0x8000);
        int bestS = 0, bestGood = -1;
        if (sm && cg_read(c0, sm, 0x8000)) {
            static const int strides[] = {0x18, 0x10, 0x20, 0x28, 0x30};
            for (int s = 0; s < 5; s++) {
                int st = strides[s], good = 0;
                for (int k = 0; k < 64; k++) {
                    uint64_t o = v2r64(sm + k * st);
                    if (!o || !yh_is_heap(o)) continue;
                    uint64_t vt = 0;
                    if (cg_read(o, &vt, 8) && yh_in_text_pac(vt)) good++;
                }
                v2l("[v2] stride=%#x vt通过=%d/64", st, good);
                if (good > bestGood) { bestGood = good; bestS = st; }
            }
        }
        if (bestS && bestGood >= 16) {
            v2l("[v2] 步长取 %#x (通过 %d/64)", bestS, bestGood);
            // ---- GWORLD 链：W 0x400 → L=*(W+0x30) 0x400 → W/L 里扫 TArray
            if (g_gw_obj) {
                uint64_t W = g_gw_obj;
                static uint8_t wb[0x800], lb2[0x800];
                v2l("[v2] GW W=%#llx (slot %#llx)", W, g_gw_slot);
                if (cg_read(W, wb, sizeof(wb))) {
                    for (int q = 0; q < 0x800; q += 0x20)
                        v2l("[v2] W+%03x: %#llx %#llx %#llx %#llx", q, v2r64(wb+q), v2r64(wb+q+8), v2r64(wb+q+16), v2r64(wb+q+24));
                    uint64_t L = v2r64(wb + 0x30);
                    v2l("[v2] GW L=*(W+0x30)=%#llx", L);
                    if (cg_read(L, lb2, sizeof(lb2))) {
                        for (int q = 0; q < 0x800; q += 0x20)
                            v2l("[v2] L+%03x: %#llx %#llx %#llx %#llx", q, v2r64(lb2+q), v2r64(lb2+q+8), v2r64(lb2+q+16), v2r64(lb2+q+24));
                    } else v2l("[v2] 读 L 失败");
                    for (int z = 0; z < 2; z++) {
                        uint8_t *bb = z ? lb2 : wb;
                        int ta = 0;
                        for (int q = 0; q + 16 <= 0x800 && ta < 32; q += 8) {
                            uint64_t p = v2r64(bb + q);
                            uint32_t cnt = v2r32(bb + q + 8), cap = v2r32(bb + q + 12);
                            if (!yh_is_heap(p) || cnt < 2 || cnt > 4096 || cap < cnt || cap > cnt * 8 + 256) continue;
                            uint64_t e[4] = {0};
                            if (!cg_read(p, e, sizeof(e))) continue;
                            int good = 0; for (int k = 0; k < 4; k++) if (e[k] && yh_obj_ok(e[k])) good++;
                            if (good < 2) continue;
                            ta++;
                            uint64_t c4 = 0; cg_read(e[0] + 0x10, &c4, 8);
                            v2l("[v2] %s TArray? off=%#x ptr=%#llx cnt=%u cap=%u e0=%#llx e0cls=%#llx e1=%#llx e2=%#llx e3=%#llx",
                                z ? "L" : "W", q, p, cnt, cap, e[0], c4, e[1], e[2], e[3]);
                        }
                        v2l("[v2] %s TArray 扫完 hits=%d", z ? "L" : "W", ta);
                    }
                    // L 的 0x20 步长条目：取第三 qword（对象指针），逐个看对象头
                    {
                        int n = 0;
                        for (int q = 0x20; q + 0x20 <= 0x800; q += 0x20) {
                            uint64_t o3 = v2r64(lb2 + q + 0x10);
                            if (!yh_is_heap(o3)) continue;
                            uint8_t ob3[0x80];
                            if (!cg_read(o3, ob3, sizeof(ob3))) { v2l("[v2] L#%d q=%#x obj=%#llx 读失败", n, q, o3); n++; continue; }
                            uint64_t ovt = v2r64(ob3), ocls = v2r64(ob3 + 0x10), onm = v2r64(ob3 + 0x18);
                            v2l("[v2] L#%d q=%#x obj=%#llx vt=%#llx cls=%#llx name=%#llx +20=%#llx +28=%#llx +30=%#llx +38=%#llx +40=%#llx +48=%#llx",
                                n, q, o3, ovt, ocls, onm, v2r64(ob3+0x20), v2r64(ob3+0x28), v2r64(ob3+0x30), v2r64(ob3+0x38), v2r64(ob3+0x40), v2r64(ob3+0x48));
                            n++;
                        }
                        v2l("[v2] L 条目扫完 n=%d", n);
                    }
                } else v2l("[v2] 读 W 失败");
            } else v2l("[v2] 没有 GWORLD 候选");
            // ---- 简单粗暴：把 119k 个对象每个 dump 0x400 字节到 v2_allobj.bin（离线分析用）
            {
                NSString *doc = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
                NSString *pa = [doc stringByAppendingPathComponent:@"v2_allobj.bin"];
                FILE *fa = fopen(pa.fileSystemRepresentation, "wb");
                if (fa) {
                    uint8_t *ob = malloc(0x400);
                    uint8_t *items = malloc(256 * (uint64_t)bestS);
                    int cnt = 0;
                    uint32_t per2 = 0x10000;
                    if (ob && items) {
                        for (uint32_t c = 0; (uint64_t)c * per2 < bestNum; c++) {
                            uint64_t cp = 0;
                            if (!cg_read(bestChunks + (uint64_t)c * 8, &cp, 8) || !yh_is_heap(cp)) break;
                            uint32_t remain = bestNum - c * per2;
                            uint32_t cn = remain < per2 ? remain : per2;
                            for (uint32_t i = 0; i < cn; i += 256) {
                                uint32_t nn = cn - i < 256 ? cn - i : 256;
                                if (!cg_read(cp + (uint64_t)i * (uint64_t)bestS, items, (uint64_t)nn * bestS)) break;
                                for (uint32_t j = 0; j < nn; j++) {
                                    uint64_t o2 = v2r64(items + (size_t)j * bestS);
                                    if (!o2 || !yh_is_heap(o2)) continue;
                                    if (!cg_read(o2, ob, 0x400)) continue;
                                    fwrite(&o2, 8, 1, fa);
                                    fwrite(ob, 1, 0x400, fa);
                                    cnt++;
                                }
                            }
                        }
                    }
                    if (ob) free(ob);
                    if (items) free(items);
                    fclose(fa);
                    v2l("[v2] 全对象 dump v2_allobj.bin cnt=%d (每条 8+1024 B)", cnt);
                } else v2l("[v2] 打不开 v2_allobj.bin");
            }
            // 快照：第 0 个 chunk 的全部 item（最多 65536 项）
            {
                uint32_t n0 = bestNum < 65536 ? bestNum : 65536;
                uint64_t bytes = (uint64_t)n0 * (uint64_t)bestS;
                uint8_t *ob = malloc((size_t)bytes);
                if (ob && cg_read(c0, ob, bytes)) {
                    NSString *doc = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
                    NSString *p2 = [doc stringByAppendingPathComponent:@"v2_objs0.bin"];
                    FILE *f = fopen(p2.fileSystemRepresentation, "wb");
                    if (f) { fwrite(ob, 1, (size_t)bytes, f); fclose(f);
                        v2l("[v2] 快照 v2_objs0.bin 已写 %llu B (n=%u stride=%#x)", (unsigned long long)bytes, n0, bestS); }
                }
                if (ob) free(ob);
            }
            // 前 3 个对象细节：vt | flags | idx | cls | outer | name
            int pr = 0;
            for (int k = 0; k < 64 && pr < 3; k++) {
                uint64_t o = v2r64(sm + k * bestS);
                if (!o || !yh_is_heap(o)) continue;
                uint64_t d[6] = {0};
                if (!cg_read(o, d, sizeof(d))) continue;
                v2l("[v2] obj=%#llx vt=%#llx flags=%#x idx=%u cls=%#llx outer=%#llx name=%#llx",
                    o, d[0], (unsigned)(uint32_t)d[1], (unsigned)(d[1] >> 32), d[2], d[3], d[4]);
                pr++;
            }
            // 小样本类统计（最多读 300 个对象的 cls）
            enum { V2C = 128 };
            static uint64_t cA[V2C]; static uint32_t cN[V2C]; int nc = 0, reads = 0;
            int maxItems = (int)(0x8000 / bestS);
            for (int k = 0; k < maxItems && reads < 300; k++) {
                uint64_t o = v2r64(sm + k * bestS);
                if (!o || !yh_is_heap(o)) continue;
                uint64_t cls = 0;
                reads++;
                if (!cg_read(o + 0x10, &cls, 8) || !cls) continue;
                int j; for (j = 0; j < nc; j++) if (cA[j] == cls) break;
                if (j == nc && nc < V2C) { cA[nc] = cls; cN[nc] = 0; nc++; }
                if (j < V2C) cN[j]++;
            }
            v2l("[v2] 类样本: 读 %d 个对象, 类数 %d", reads, nc);
            // 打印前 8 个类（按数量）
            for (int t = 0; t < 8; t++) {
                int bi = -1;
                for (int j = 0; j < nc; j++) if (cN[j] && (bi < 0 || cN[j] > cN[bi])) bi = j;
                if (bi < 0) break;
                uint64_t vt = 0, nm = 0;
                cg_read(cA[bi], &vt, 8);
                cg_read(cA[bi] + 0x20, &nm, 8);
                v2l("[v2] 类#%d cls=%#llx n=%u vt=%#llx name=%#llx", t, cA[bi], cN[bi], vt, nm);
                cN[bi] = 0;
            }

            // ---- 3.5 FNamePool 候选扫描（+0xcc 掩码 / +0xd0 / +0xd8 堆指针 / EName 表）
            {
                int npc = 0;
                for (uint64_t o = 0; o + 0x491d0 <= span; o += 8) {
                    uint32_t mask = v2r32(buf + o + 0xcc);
                    if (mask < 0xff || mask > 0xfffff) continue;
                    if ((mask & (mask + 1)) != 0) continue;
                    uint64_t p0 = v2r64(buf + o + 0xd0), p1 = v2r64(buf + o + 0xd8);
                    if (!yh_is_heap(p0) || !yh_is_heap(p1)) continue;
                    npc++;
                    v2l("[v2] Pool候选#%d @%#llx mask=%#x +d0=%#llx +d8=%#llx",
                        npc, scan_lo + o, mask, p0, p1);
                    uint32_t names[12] = {0};
                    memcpy(names, buf + o + 0x491cc, sizeof(names));
                    v2l("[v2]   ename12: %#x %#x %#x %#x %#x %#x %#x %#x %#x %#x %#x %#x",
                        names[0], names[1], names[2], names[3], names[4], names[5],
                        names[6], names[7], names[8], names[9], names[10], names[11]);
                    uint32_t bk[4] = {0};
                    if (cg_read(p0, bk, sizeof(bk)))
                        v2l("[v2]   bucket0-3: %#x %#x %#x %#x", bk[0], bk[1], bk[2], bk[3]);
                    uint64_t ex = 0;
                    if (cg_read(p1, &ex, 8)) v2l("[v2]   +d8首qword=%#llx", ex);
                    if (npc >= 6) break;
                }
                if (!npc) v2l("[v2] FNamePool 候选 0 个");
            }
            // ---- 3.6 直接找 EName 表：一串递增的 u32 FName id（EName 初始化按顺序插入）
            {
                int ne = 0;
                uint64_t n4 = span & ~3ULL;
                int maxruns = 0;
                for (uint64_t o = 0; o + 64 <= n4; o += 4) {
                    uint32_t a0 = v2r32(buf + o);
                    if (a0 == 0 || a0 > 4000000) continue;
                    int ok = 1; uint32_t prev = a0;
                    for (int k = 1; k < 16; k++) {
                        uint32_t v = v2r32(buf + o + (uint64_t)k * 4);
                        if (v <= prev || v - prev > 200 || v > 4000000) { ok = 0; break; }
                        prev = v;
                    }
                    if (!ok) continue;
                    ne++;
                    if (ne <= 6) {
                        v2l("[v2] ENameSeq#%d @%#llx: %#x %#x %#x %#x %#x %#x %#x %#x",
                            ne, scan_lo + o, a0, v2r32(buf+o+4), v2r32(buf+o+8), v2r32(buf+o+12),
                            v2r32(buf+o+16), v2r32(buf+o+20), v2r32(buf+o+24), v2r32(buf+o+28));
                        v2l("[v2]   -> pool≈%#llx", scan_lo + o - 0x491cc);
                    }
                    if (ne == 1) {
                        for (int q = -32; q < 0x380; q += 32) {
                            if (o + (int64_t)q < 0 || o + (int64_t)q + 32 > (int64_t)n4) continue;
                            v2l("[v2] SEQ+%03x: %#x %#x %#x %#x %#x %#x %#x %#x",
                                q + 32, v2r32(buf+o+q), v2r32(buf+o+q+4), v2r32(buf+o+q+8), v2r32(buf+o+q+12),
                                v2r32(buf+o+q+16), v2r32(buf+o+q+20), v2r32(buf+o+q+24), v2r32(buf+o+q+28));
                        }
                    }
                    o += 60;
                    if (ne >= 6) break;
                }
                if (!ne) v2l("[v2] 没找到 EName 递增序列");
                (void)maxruns;
            }

            // ---- 4. 全量扫 70407 个：类直方图 + 多字段回指校验找 UWorld 候选
            v2l("[v2] 全量扫 %u 个对象…", bestNum);
            enum { VC = 8192 };
            static uint64_t vcA[VC]; static uint32_t vcN[VC]; static uint64_t vcS[VC];
            static uint64_t vcO[VC][16];
            int vn = 0, vfound = 0, vreads = 0, vbad = 0, lvreads = 0;
            uint8_t *ib = malloc(256 * (uint64_t)bestS);
            if (ib) {
                uint32_t vper = 0x10000;
                for (uint32_t c = 0; (uint64_t)c * vper < bestNum; c++) {
                    uint64_t cp = 0;
                    if (!cg_read(bestChunks + (uint64_t)c * 8, &cp, 8) || !yh_is_heap(cp)) break;
                    uint32_t remain = bestNum - c * vper;
                    uint32_t cnt = remain < vper ? remain : vper;
                    for (uint32_t i = 0; i < cnt; i += 256) {
                        uint32_t nn = cnt - i < 256 ? cnt - i : 256;
                        if (!cg_read(cp + (uint64_t)i * (uint64_t)bestS, ib, (uint64_t)nn * bestS)) break;
                        for (uint32_t j = 0; j < nn; j++) {
                            uint64_t o = v2r64(ib + (size_t)j * bestS);
                            if (!o || !yh_is_heap(o)) continue;
                            uint8_t ob[0x50];
                            vreads++;
                            if (!cg_read(o, ob, sizeof(ob))) { vbad++; continue; }
                            uint64_t cls = v2r64(ob + 0x10);
                            if (cls) {
                                int k; for (k = 0; k < vn; k++) if (vcA[k] == cls) break;
                                if (k == vn && vn < VC) { vcA[vn] = cls; vcN[vn] = 0; vcS[vn] = o; vn++; }
                                if (k < VC) { if (vcN[k] < 16) vcO[k][vcN[k]] = o; vcN[k]++; }
                            }
                            static const int woffs[] = {0x28, 0x30, 0x38, 0x40, 0x48};
                            for (int s = 0; s < 5 && vfound < 8 && lvreads < 60000; s++) {
                                uint64_t v = v2r64(ob + woffs[s]);
                                uint64_t ln = 0;
                                if (!yh_heap_norm(v, &ln)) continue;
                                uint8_t lb[0x100];
                                lvreads++;
                                if (!cg_read(ln, lb, sizeof(lb))) continue;
                                int back = 0;
                                for (int q = 0; q + 8 <= 0x100; q += 8) if (v2r64(lb + q) == o) { back = 1; break; }
                                if (back) {
                                    vfound++;
                                    v2l("[v2] World候选#%d o=%#llx off=%#x ptr=%#llx cls=%#llx",
                                        vfound, o, woffs[s], ln, cls);
                                    break;
                                }
                            }
                        }
                    }
                    v2l("[v2] chunk%u 完 reads=%d bad=%d 类=%d 候选=%d lvreads=%d", c, vreads, vbad, vn, vfound, lvreads);
                }
                free(ib);
            }
            v2l("[v2] 全量扫完 reads=%d 坏=%d 类=%d World候选=%d lvreads=%d",
                vreads, vbad, vn, vfound, lvreads);
            // ---- 5. 对实例数 <=16 的小类，逐对象试 0x20~0x80 字段回指，找 UWorld
            {
                static const int offs2[] = {0x20,0x28,0x30,0x38,0x40,0x48,0x50,0x58,0x60,0x68,0x70,0x78,0x80};
                int nh[13] = {0};
                int printed = 0, tested = 0;
                static uint64_t hCls[128], hObj[128], hPtr[128]; static uint32_t hN[128]; static int hOff[128];
                int hn = 0;
                for (int k = 0; k < vn; k++) {
                    if (vcN[k] < 1 || vcN[k] > 16) continue;
                    int lim = vcN[k] < 16 ? vcN[k] : 16;
                    for (int m = 0; m < lim; m++) {
                        uint64_t o = vcO[k][m];
                        if (!o) continue;
                        uint8_t ob[0x90];
                        tested++;
                        if (!cg_read(o, ob, sizeof(ob))) continue;
                        for (int s = 0; s < 13; s++) {
                            uint64_t v = v2r64(ob + offs2[s]);
                            uint64_t ln = 0;
                            if (!yh_heap_norm(v, &ln)) continue;
                            uint8_t lb[0x100];
                            if (!cg_read(ln, lb, sizeof(lb))) continue;
                            if (!yh_in_text_pac(v2r64(lb))) continue;
                            int back = 0;
                            for (int q = 0; q + 8 <= 0x100; q += 8) if (v2r64(lb + q) == o) { back = 1; break; }
                            if (back) {
                                nh[s]++;
                                if (printed < 24) {
                                    printed++;
                                    v2l("[v2] 回指 cls=%#llx n=%u obj=%#llx off=%#x ptr=%#llx",
                                        vcA[k], vcN[k], o, offs2[s], ln);
                                }
                                if (hn < 128) { hCls[hn]=vcA[k]; hN[hn]=vcN[k]; hObj[hn]=o; hOff[hn]=offs2[s]; hPtr[hn]=ln; hn++; }
                            }
                        }
                    }
                }
                v2l("[v2] 小类回指测试完 tested=%d 已打印=%d", tested, printed);
                for (int s = 0; s < 13; s++) if (nh[s]) v2l("[v2] 回指统计 off=%#x 次数=%d", offs2[s], nh[s]);
                // 重点候选明细 dump（只 dump off=0x20/0x28/0x30，最多 4 个）
                {
                    int det = 0;
                    for (int i = 0; i < hn && det < 4; i++) {
                        if (!(hOff[i] == 0x20 || hOff[i] == 0x28 || hOff[i] == 0x30)) continue;
                        det++;
                        v2l("[v2] DET cls=%#llx n=%u obj=%#llx off=%#x ptr=%#llx",
                            hCls[i], hN[i], hObj[i], hOff[i], hPtr[i]);
                        uint8_t db[0x100];
                        if (cg_read(hObj[i], db, sizeof(db))) {
                            for (int q = 0; q < 0x100; q += 0x20) {
                                v2l("[v2]   o+%02x: %#llx %#llx %#llx %#llx", q,
                                    v2r64(db+q), v2r64(db+q+8), v2r64(db+q+16), v2r64(db+q+24));
                            }
                        }
                        if (cg_read(hPtr[i], db, sizeof(db))) {
                            for (int q = 0; q < 0x100; q += 0x20) {
                                v2l("[v2]   p+%02x: %#llx %#llx %#llx %#llx", q,
                                    v2r64(db+q), v2r64(db+q+8), v2r64(db+q+16), v2r64(db+q+24));
                            }
                        }
                    }
                }
                // ---- 6. 互指对 (A off=0x28 -> B ; B off=0x20 -> A)：dump B 0x400 + 扫 TArray
                {
                    int ai = -1, bi = -1;
                    for (int i = 0; i < hn && ai < 0; i++) {
                        if (hOff[i] != 0x28) continue;
                        for (int j = 0; j < hn; j++) {
                            if (hOff[j] == 0x20 && hObj[j] == hPtr[i] && hPtr[j] == hObj[i]) { ai = i; bi = j; break; }
                        }
                    }
                    if (ai >= 0) {
                        uint64_t objs2[2] = { hObj[ai], hObj[bi] };
                        uint64_t clss2[2] = { hCls[ai], hCls[bi] };
                        v2l("[v2] PAIR A=%#llx(cls=%#llx) B=%#llx(cls=%#llx)", objs2[0], clss2[0], objs2[1], clss2[1]);
                        uint8_t db[0x600];
                        for (int z = 0; z < 2; z++) {
                            uint64_t O = objs2[z];
                            if (!cg_read(O, db, sizeof(db))) continue;
                            for (int q = 0; q < 0x600; q += 0x20)
                                v2l("[v2] %c+%03x: %#llx %#llx %#llx %#llx", z ? 'B' : 'A', q, v2r64(db+q), v2r64(db+q+8), v2r64(db+q+16), v2r64(db+q+24));
                            int ta = 0;
                            for (int q = 0; q + 16 <= 0x600 && ta < 10; q += 8) {
                                uint64_t p = v2r64(db + q);
                                uint32_t cnt = v2r32(db + q + 8), cap = v2r32(db + q + 12);
                                if (!yh_is_heap(p) || cnt < 4 || cnt > 8192 || cap < cnt || cap > cnt*8+64) continue;
                                uint64_t e[4] = {0};
                                if (!cg_read(p, e, sizeof(e))) continue;
                                int good = 0; for (int k = 0; k < 4; k++) if (e[k] && yh_obj_ok(e[k])) good++;
                                if (good < 2) continue;
                                ta++;
                                v2l("[v2] %c TArray? off=%#x ptr=%#llx cnt=%u cap=%u e0=%#llx e1=%#llx e2=%#llx e3=%#llx",
                                    z ? 'B' : 'A', q, p, cnt, cap, e[0], e[1], e[2], e[3]);
                            }
                            if (!ta) v2l("[v2] %c 里没扫到 TArray 候选", z ? 'B' : 'A');
                        }
                    } else {
                        v2l("[v2] 没找到 off=0x28/0x20 互指对");
                    }
                }
            }
            {
                int c1 = 0, c14 = 0, c58 = 0;
                for (int k = 0; k < vn; k++) { if (vcN[k] == 1) c1++; else if (vcN[k] <= 4) c14++; else if (vcN[k] <= 8) c58++; }
                v2l("[v2] 类规模: n=1:%d n2-4:%d n5-8:%d", c1, c14, c58);
                int pr = 0;
                for (int k = 0; k < vn && pr < 16; k++) {
                    if (vcN[k] >= 2 && vcN[k] <= 8) {
                        pr++;
                        v2l("[v2] 小类 cls=%#llx n=%u 样本=%#llx", vcA[k], vcN[k], vcS[k]);
                    }
                }
            }
            for (int t = 0; t < 12; t++) {
                int bi = -1;
                for (int k = 0; k < vn; k++) if (vcN[k] && (bi < 0 || vcN[k] > vcN[bi])) bi = k;
                if (bi < 0) break;
                v2l("[v2] 类#%d cls=%#llx n=%u 样本=%#llx", t, vcA[bi], vcN[bi], vcS[bi]);
                vcN[bi] = 0;
            }
        }
        if (sm) free(sm);
    }
    // ===== v19: 照 Android 源码（秋叶开源瓦）在 iOS 上验证 UWorld 链与偏移 =====
    {
        uint64_t slot = 0, p1 = 0, p2 = 0, w = 0;
        for (uint64_t o = 0; o + 8 <= span && !w; o += 8) {
            uint64_t v = v2r64(buf + o);
            if (v < 0x100000000ULL || v >= 0x800000000ULL || (v & 7)) continue;
            uint64_t q1 = 0, q2 = 0, q3 = 0;
            if (!cg_read(v + 0x70, &q1, 8) || !yh_is_heap(q1)) continue;
            if (!cg_read(q1 + 0x70, &q2, 8) || !yh_is_heap(q2)) continue;
            if (!cg_read(q2 + 0x30, &q3, 8) || !yh_is_heap(q3)) continue;
            uint64_t ow = 0;
            if (!cg_read(q3 + 0xB8, &ow, 8) || ow != q2) continue;   // ULevel::OwningWorld == UWorld
            if (!w) { slot = scan_lo + o; p1 = v; p2 = q1; w = q2; }
            v2l("[v20] 链候选 slot=%#llx p1=%#llx p2=%#llx w=%#llx lv=%#llx", scan_lo + o, v, q1, q2, q3);
        }
        v2l("[v19] 世界链 slot=%#llx p1=%#llx p2=%#llx w=%#llx", slot, p1, p2, w);
        if (w) {
            uint64_t lv30 = 0, lv38 = 0, gsA = 0, gsB = 0;
            cg_read(w + 0x30, &lv30, 8);
            cg_read(w + 0x38, &lv38, 8);
            cg_read(w + 0x1C0, &gsA, 8);
            cg_read(w + 0x198, &gsB, 8);
            v2l("[v19] lv30=%#llx lv38=%#llx gsA=%#llx gsB=%#llx", lv30, lv38, gsA, gsB);
            const char *nm[6] = {"gsA+2E0", "gsB+2E0", "lv38+98", "lv30+98", "lv38+568", "lv30+568"};
            uint64_t nodes[4] = { gsA, gsB, lv38, lv30 };
            const uint32_t oArr[6] = {0x2E0, 0x2E0, 0x98, 0x98, 0x568, 0x568};
            const uint32_t oCnt[6] = {0x2E8, 0x2E8, 0xA0, 0xA0, 0x570, 0x570};
            const int nIdx[6] = {0, 1, 2, 3, 2, 3};
            const uint64_t stp[6] = {8, 8, 8, 8, 0x10, 0x10};
            uint64_t arr6[6] = {0}; uint32_t cnt6[6] = {0};
            for (int k = 0; k < 6; k++) {
                uint64_t nd = nodes[nIdx[k]];
                if (nd) { cg_read(nd + oArr[k], &arr6[k], 8); cg_read(nd + oCnt[k], &cnt6[k], 4); }
                v2l("[v19] %s nd=%#llx arr=%#llx cnt=%u", nm[k], nd, arr6[k], cnt6[k]);
            }
            v20_tarr("lv30", lv30); v20_tarr("lv38", lv38); v20_tarr("gsA", gsA); v20_tarr("gsB", gsB);
            const int pr6[6] = {4, 2, 0, 5, 3, 1};
            int bestI = -1;
            for (int oi = 0; oi < 6; oi++) {
                int k = pr6[oi];
                if (arr6[k] > 0xffff && cnt6[k] > 0 && cnt6[k] < 50000) {
                    if (k <= 1 && cnt6[k] < 2) continue;
                    if (bestI < 0) bestI = k;
                }
            }
            if (bestI >= 0) {
                uint64_t arr = arr6[bestI]; int cnt = (int)cnt6[bestI]; uint64_t step = stp[bestI];
                v2l("[v19] 用源=%s arr=%#llx cnt=%d step=%#llx", nm[bestI], arr, cnt, step);
                int hitFilter = 0, printed = 0;
                for (int i = 0; i < cnt && i < 4000; i++) {
                    uint64_t raw = 0;
                    if (!cg_read(arr + (uint64_t)i * step, &raw, 8)) break;
                    if (raw < 0x10000000ULL) continue;
                    uint64_t c0 = raw, c1 = 0, c2 = 0;
                    cg_read(raw + 0x48, &c1, 8);
                    cg_read(raw + 0x328, &c2, 8);
                    uint64_t cc[3] = {c0, c1, c2};
                    uint64_t p = 0;
                    for (int k = 0; k < 3; k++) {
                        if (cc[k] < 0x10000000ULL || (cc[k] & 3)) continue;
                        float fc = 0;
                        if (!cg_read(cc[k] + 0x3FC, &fc, 4)) continue;
                        if (fabsf(fc - 58.0f) <= 0.5f) { p = cc[k]; break; }
                    }
                    if (!p) continue;
                    hitFilter++;
                    if (printed < 14) {
                        printed++;
                        float xyz[3] = {0}; cg_read(p + 0x198, xyz, 12);
                        uint16_t nm16[8] = {0}; cg_read(p + 0x3A0, nm16, 16);
                        uint32_t team = 0; cg_read(p + 0x4C0, &team, 4);
                        v2l("[v19] ACT#%d p=%#llx pos=%.1f,%.1f,%.1f team=%u name0=%#x", printed, p, xyz[0], xyz[1], xyz[2], team, nm16[0]);
                    }
                }
                v2l("[v19] 遍历完 过滤命中=%d (cnt=%d)", hitFilter, cnt);
            } else {
                v2l("[v19] 六个候选数组都没有效");
            }
            // ---- v21: 用 lv30+0x98 的数组验角色（秋叶 offset：过滤 +0x3FC==58，坐标 +0x198）
            if (arr6[3] > 0xffff && cnt6[3] > 0) {
                uint64_t av = arr6[3]; int cv = (int)cnt6[3];
                v2l("[v21] 用 lv30+0x98 arr=%#llx cnt=%d", av, cv);
                int hits = 0, diag = 0;
                for (int i = 0; i < cv && i < 4000; i++) {
                    uint64_t raw = 0;
                    if (!cg_read(av + (uint64_t)i * 8, &raw, 8)) break;
                    uint64_t cc[3] = { raw, 0, 0 };
                    if (yh_is_heap(raw)) { cg_read(raw + 0x48, &cc[1], 8); cg_read(raw + 0x328, &cc[2], 8); }
                    if (i < 3) {
                        for (int k = 0; k < 3; k++) {
                            float ff = -1.f; if (cc[k] > 0x10000000ULL) cg_read(cc[k] + 0x3FC, &ff, 4);
                            if (diag < 9) { diag++; v2l("[v21] 诊断 i=%d k=%d raw=%#llx p=%#llx fc=%g", i, k, raw, cc[k], ff); }
                        }
                    }
                    uint64_t p = 0;
                    for (int k = 0; k < 3; k++) {
                        if (cc[k] < 0x10000000ULL || (cc[k] & 3)) continue;
                        float fc = 0;
                        if (!cg_read(cc[k] + 0x3FC, &fc, 4)) continue;
                        if (fabsf(fc - 58.0f) <= 0.5f) { p = cc[k]; break; }
                    }
                    if (!p) continue;
                    hits++;
                    if (hits <= 14) {
                        float xyz[3] = {0}; cg_read(p + 0x198, xyz, 12);
                        uint16_t nm16[8] = {0}; cg_read(p + 0x3A0, nm16, 16);
                        uint32_t team = 0; cg_read(p + 0x4C0, &team, 4);
                        v2l("[v21] ACT#%d p=%#llx pos=%.1f,%.1f,%.1f team=%u nm0=%#x", hits, p, xyz[0], xyz[1], xyz[2], team, nm16[0]);
                    }
                }
                v2l("[v21] 88数组 过滤命中=%d", hits);
            }
            // Controller / pawn / camera
            uint64_t pc = 0;
            cg_read(p1 + 0x30, &pc, 8);
            uint64_t self = 0;
            if (pc) { cg_read(pc + 0x2F8, &self, 8); if (!yh_is_heap(self)) cg_read(pc + 0x348, &self, 8); }
            uint64_t cam = 0;
            if (pc) cg_read(pc + 0x360, &cam, 8);
            v2l("[v19] pc=%#llx self=%#llx cam=%#llx", pc, self, cam);
            if (cam) {
                float pos[3] = {0}, rot[3] = {0}, fov = 0;
                cg_read(cam + 0x1BE0, pos, 12); cg_read(cam + 0x1BF8, rot, 12); cg_read(cam + 0x1C04, &fov, 4);
                v2l("[v19] camPOV1 pos=%.1f,%.1f,%.1f rot=%.1f,%.1f,%.1f fov=%.1f", pos[0], pos[1], pos[2], rot[0], rot[1], rot[2], fov);
                if (!(fov > 1.f && fov < 179.f)) {
                    cg_read(cam + 0x21F0, pos, 12); cg_read(cam + 0x2208, rot, 12); cg_read(cam + 0x2214, &fov, 4);
                    v2l("[v19] camPOV2 pos=%.1f,%.1f,%.1f rot=%.1f,%.1f,%.1f fov=%.1f", pos[0], pos[1], pos[2], rot[0], rot[1], rot[2], fov);
                }
            }
            // matrix chain
            int mh = 0;
            for (uint64_t o = 0; o + 8 <= span && mh < 3; o += 8) {
                uint64_t m1 = v2r64(buf + o);
                if (!yh_is_heap(m1)) continue;
                uint64_t m2 = 0, m3 = 0;
                if (!cg_read(m1 + 0x10, &m2, 8) || !yh_is_heap(m2)) continue;
                if (!cg_read(m2 + 8, &m3, 8) || !yh_is_heap(m3)) continue;
                float M[16];
                if (!cg_read(m3 + 0x690, M, 64)) continue;
                int ok = 1, nz = 0;
                for (int q = 0; q < 16; q++) { if (!isfinite(M[q]) || fabsf(M[q]) > 1e5f) ok = 0; if (fabsf(M[q]) > 1e-6f) nz++; }
                if (!ok || nz < 8) continue;
                mh++;
                v2l("[v19] MATRIX slot=%#llx m1=%#llx m2=%#llx m3=%#llx", scan_lo + o, m1, m2, m3);
                v2l("[v19]   M %.4f %.4f %.4f %.4f | %.4f %.4f %.4f %.4f | %.4f %.4f %.4f %.4f | %.4f %.4f %.4f %.4f",
                    M[0], M[1], M[2], M[3], M[4], M[5], M[6], M[7], M[8], M[9], M[10], M[11], M[12], M[13], M[14], M[15]);
            }
            if (!mh) v2l("[v19] 矩阵没找到");
        }
    }
    free(buf);
    return 0;
}

static uint64_t g_esp_p1 = 0;
static uint64_t g_esp_w = 0;
static int esp_pick_arr(uint64_t w, uint64_t lv, uint64_t *arrOut, uint32_t *cntOut, int *srcOut);

#pragma mark - 干净版 ESP 探测（v3 日志）

static void v3l(const char *fmt, ...) {
    char b[640];
    va_list ap; va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    char line[700];
    snprintf(line, sizeof(line), "%s\n", b);
    log_write(line);
}

int yh_esp_probe(void)
{
    g_RC_verbose = false;
    uint64_t base = cg_unity_base();
    if (!base) { v3l("[v3] base=0"); return -1; }
    yh_seg segs[32];
    int ns = yh_parse_macho(base, segs, 32);
    if (ns <= 0) { v3l("[v3] 段表失败"); return -2; }
    uint64_t dlo = 0, dhi = 0;
    for (int i = 0; i < ns; i++) {
        if (!strcmp(segs[i].name, "__DATA")) {
            dlo = base + (segs[i].vmaddr - 0x100000000ULL);
            dhi = dlo + segs[i].vmsize;
        }
    }
    if (!dlo) { v3l("[v3] 没 __DATA"); return -3; }
    g_img_lo = base;
    g_img_hi = dlo;
    g_data_lo = dlo; g_data_hi = dhi;

    uint64_t scan_lo = dlo + 0x11bf000ULL, scan_hi = dhi;
    uint64_t span = scan_hi - scan_lo;
    uint8_t *buf = malloc((size_t)span);
    if (!buf) return -4;
    for (uint64_t a = 0; a < span; a += 0x4000) {
        uint64_t n = span - a < 0x4000 ? span - a : 0x4000;
        if (!cg_read(scan_lo + a, buf + a, n)) { }
    }

    // 1) 世界链：slot → p1 → +0x70 → p2 → +0x70 → w，且 *(lv+0xB8)==w
    uint64_t p1 = 0, w = 0;
    for (uint64_t o = 0; o + 8 <= span && !w; o += 8) {
        uint64_t v = v2r64(buf + o);
        if (v < 0x100000000ULL || v >= 0x800000000ULL || (v & 7)) continue;
        uint64_t q1 = 0, q2 = 0, lv0 = 0, ow = 0;
        if (!cg_read(v + 0x70, &q1, 8) || !yh_is_heap(q1)) continue;
        if (!cg_read(q1 + 0x70, &q2, 8) || !yh_is_heap(q2)) continue;
        if (!cg_read(q2 + 0x30, &lv0, 8) || !yh_is_heap(lv0)) continue;
        if (!cg_read(lv0 + 0xB8, &ow, 8) || ow != q2) continue;
        p1 = v; w = q2;
    }
    if (!w) { v3l("[v3] 世界链没找到"); free(buf); return -5; }
    uint64_t lv = 0, arr = 0; uint32_t cnt = 0; int src = -1;
    cg_read(w + 0x30, &lv, 8);
    if (lv) esp_pick_arr(w, lv, &arr, &cnt, &src);
    g_esp_p1 = p1; g_esp_w = w;
    v3l("[v3] W=%#llx lv=%#llx actors=%#llx cnt=%u 源=%d", w, lv, arr, cnt, src);

    // 2) 相机
    uint64_t pc = 0, self = 0, cam = 0;
    cg_read(p1 + 0x30, &pc, 8);
    if (pc) {
        cg_read(pc + 0x2F8, &self, 8);
        if (!yh_is_heap(self)) cg_read(pc + 0x348, &self, 8);
        cg_read(pc + 0x360, &cam, 8);
    }
    float cpos[3] = {0}, crot[3] = {0}, cfov = 0;
    if (cam) { cg_read(cam + 0x1BE0, cpos, 12); cg_read(cam + 0x1BF8, crot, 12); cg_read(cam + 0x1C04, &cfov, 4); }
    v3l("[v3] pc=%#llx self=%#llx cam=%#llx", pc, self, cam);
    v3l("[v3] CAM pos=%.1f,%.1f,%.1f rot=%.1f,%.1f,%.1f fov=%.1f", cpos[0], cpos[1], cpos[2], crot[0], crot[1], crot[2], cfov);

    // 3) 角色
    int hits = 0;
    uint64_t hitP[16] = {0};
    if (arr > 0xffff && cnt > 0) {
        float SW = 393.0f, SH = 852.0f;
        float pitch = crot[0] * 3.14159265f / 180.f, yaw = crot[1] * 3.14159265f / 180.f;
        float cY = cosf(yaw), sY = sinf(yaw), cP = cosf(pitch), sP = sinf(pitch);
        float fx = cP * cY, fy = cP * sY, fz = sP;
        float rx = -sY, ry = cY, rz = 0;
        float stdv = -sP * cY, uy = -sP * sY, uz = cP;
        float tf = (SW * 0.5f) / tanf(cfov * 3.14159265f / 360.f);
        int diag = 0;
        for (int i = 0; i < (int)cnt && i < 4000; i++) {
            uint64_t raw = 0;
            if (!cg_read(arr + (uint64_t)i * 8, &raw, 8)) break;
            uint64_t cc[3] = { raw, 0, 0 };
            if (yh_is_heap(raw)) { cg_read(raw + 0x48, &cc[1], 8); cg_read(raw + 0x328, &cc[2], 8); }
            if (hits == 0 && i < 3) {
                for (int k = 0; k < 3; k++) {
                    float ff = -1.f;
                    if (cc[k] > 0x10000000ULL) cg_read(cc[k] + 0x3FC, &ff, 4);
                    if (diag < 9) { diag++; v3l("[v3] 诊断 i=%d k=%d raw=%#llx p=%#llx fc=%g", i, k, raw, cc[k], ff); }
                }
            }
            uint64_t p = 0;
            for (int k = 0; k < 3; k++) {
                if (cc[k] < 0x10000000ULL || (cc[k] & 3)) continue;
                float fc = 0;
                if (!cg_read(cc[k] + 0x3FC, &fc, 4)) continue;
                if (fabsf(fc - 58.0f) <= 0.5f) { p = cc[k]; break; }
            }
            if (!p) continue;
            hits++;
            if (hits <= 16) hitP[hits - 1] = p;
            if (hits <= 16) {
                float pos[3] = {0};
                cg_read(p + 0xa8, pos, 12);   // v25: iOS 坐标偏移 = +0xa8（v24 near+0xa8 命中）
                float dx = pos[0] - cpos[0], dy = pos[1] - cpos[1], dz = pos[2] - cpos[2];
                float dR = dx * rx + dy * ry + dz * rz;
                float dU = dx * stdv + dy * uy + dz * uz;
                float dF = dx * fx + dy * fy + dz * fz;
                uint32_t team = 0; cg_read(p + 0x4C0, &team, 4);
                if (dF > 1.0f) {
                    float sx = SW * 0.5f + dR / dF * tf;
                    float sy = SH * 0.5f - dU / dF * tf;
                    v3l("[v3] ACT%d p=%#llx pos=%.0f,%.0f,%.0f team=%u 屏=%.0f,%.0f dF=%.0f", hits, p, pos[0], pos[1], pos[2], team, sx, sy, dF);
                } else {
                    v3l("[v3] ACT%d p=%#llx pos=%.0f,%.0f,%.0f team=%u 背后 dF=%.0f", hits, p, pos[0], pos[1], pos[2], team, dF);
                }
            }
        }
    }
    v3l("[v3] 角色命中=%d", hits);
    free(buf);
    return 0;
}

static int esp_pick_arr(uint64_t w, uint64_t lv, uint64_t *arrOut, uint32_t *cntOut, int *srcOut)
{
    uint64_t lv38 = 0, gsA = 0;
    cg_read(w + 0x38, &lv38, 8);
    cg_read(w + 0x1C0, &gsA, 8);
    const uint64_t base[5] = { lv, lv, lv38, lv38, gsA };
    const uint32_t oa[5] = { 0x98, 0xa8, 0x98, 0x568, 0x2E0 };
    const uint32_t oc[5] = { 0xa0, 0xb0, 0xa0, 0x570, 0x2E8 };
    for (int i = 0; i < 5; i++) {
        if (!base[i]) continue;
        uint64_t a = 0; uint32_t c = 0;
        if (!cg_read(base[i] + oa[i], &a, 8)) continue;
        if (!cg_read(base[i] + oc[i], &c, 4)) continue;
        if (a > 0xffffULL && a < 0x800000000ULL && c > 0 && c < 5000) {
            if (arrOut) *arrOut = a;
            if (cntOut) *cntOut = c;
            if (srcOut) *srcOut = i;
            return 1;
        }
    }
    return 0;
}

static uint64_t esp_locate_p1(void)
{
    uint64_t base = cg_unity_base();
    if (!base) return 0;
    yh_seg segs[32];
    int ns = yh_parse_macho(base, segs, 32);
    if (ns <= 0) return 0;
    uint64_t dlo = 0, dhi = 0;
    for (int i = 0; i < ns; i++) {
        if (!strcmp(segs[i].name, "__DATA")) {
            dlo = base + (segs[i].vmaddr - 0x100000000ULL);
            dhi = dlo + segs[i].vmsize;
        }
    }
    if (!dlo) return 0;
    g_img_lo = base; g_img_hi = dlo; g_data_lo = dlo; g_data_hi = dhi;
    uint64_t scan_lo = dlo + 0x11bf000ULL, span = dhi - scan_lo;
    uint8_t *buf = malloc((size_t)span);
    if (!buf) return 0;
    for (uint64_t a = 0; a < span; a += 0x4000) {
        uint64_t n = span - a < 0x4000 ? span - a : 0x4000;
        if (!cg_read(scan_lo + a, buf + a, n)) { }
    }
    uint64_t p1 = 0;
    for (uint64_t o = 0; o + 8 <= span && !p1; o += 8) {
        uint64_t v = v2r64(buf + o);
        if (v < 0x100000000ULL || v >= 0x800000000ULL || (v & 7)) continue;
        uint64_t q1 = 0, q2 = 0, lv0 = 0, ow = 0;
        if (!cg_read(v + 0x70, &q1, 8) || !yh_is_heap(q1)) continue;
        if (!cg_read(q1 + 0x70, &q2, 8) || !yh_is_heap(q2)) continue;
        if (!cg_read(q2 + 0x30, &lv0, 8) || !yh_is_heap(lv0)) continue;
        if (!cg_read(lv0 + 0xB8, &ow, 8) || ow != q2) continue;
        p1 = v; g_esp_w = q2;
    }
    free(buf);
    return p1;
}

int yh_esp_start(void)
{
    g_RC_verbose = false;
    g_esp_p1 = esp_locate_p1();
    return g_esp_p1 ? 0 : -1;
}

int yh_esp_frame(float *out, int maxBoxes)
{
    g_RC_verbose = false;
    if (!g_esp_p1 || !out || maxBoxes <= 0) return -1;
    uint64_t p1 = g_esp_p1, p2 = 0, w = 0, lv = 0, pc = 0, cam = 0, self = 0;
    if (!cg_read(p1 + 0x70, &p2, 8) || !yh_is_heap(p2)) return -1;
    if (!cg_read(p2 + 0x70, &w, 8) || !yh_is_heap(w)) return -1;
    if (!cg_read(w + 0x30, &lv, 8) || !yh_is_heap(lv)) return -1;
    if (!cg_read(p1 + 0x30, &pc, 8) || !yh_is_heap(pc)) return -1;
    cg_read(pc + 0x2F8, &self, 8);
    if (!cg_read(pc + 0x360, &cam, 8) || !yh_is_heap(cam)) return -1;
    float cpos[3] = {0}, crot[3] = {0}, cfov = 0;
    if (!cg_read(cam + 0x1BE0, cpos, 12)) return -1;
    if (!cg_read(cam + 0x1BF8, crot, 12)) return -1;
    if (!cg_read(cam + 0x1C04, &cfov, 4)) return -1;
    if (!(cfov > 1.f && cfov < 179.f)) return -1;

    float SW = (float)UIScreen.mainScreen.bounds.size.width;
    float SH = (float)UIScreen.mainScreen.bounds.size.height;
    if (SW < 10.f || SH < 10.f) return -1;

    float pitch = crot[0] * 3.14159265f / 180.f, yaw = crot[1] * 3.14159265f / 180.f;
    float cY = cosf(yaw), sY = sinf(yaw), cP = cosf(pitch), sP = sinf(pitch);
    float fwd[3] = { cP * cY, cP * sY, sP };
    float rgt[3] = { -sY, cY, 0 };
    float upv[3] = { -sP * cY, -sP * sY, cP };
    float tf = (SW * 0.5f) / tanf(cfov * 3.14159265f / 360.f);

    uint64_t lv38 = 0, gsA = 0;
    cg_read(w + 0x38, &lv38, 8);
    cg_read(w + 0x1C0, &gsA, 8);
    struct { uint64_t node; uint32_t oa, oc, stride; } srcs[5] = {
        { lv,   0x98,  0xa0,  8 },
        { lv,   0xa8,  0xb0,  8 },
        { lv38, 0x98,  0xa0,  8 },
        { lv38, 0x568, 0x570, 0x10 },
        { gsA,  0x2E0, 0x2E8, 8 },
    };
    uint64_t seen[32]; int nseen = 0; int nb = 0;
    for (int si = 0; si < 5 && nb < maxBoxes; si++) {
        if (!srcs[si].node) continue;
        uint64_t arr = 0; uint32_t cnt = 0;
        if (!cg_read(srcs[si].node + srcs[si].oa, &arr, 8)) continue;
        if (!cg_read(srcs[si].node + srcs[si].oc, &cnt, 4)) continue;
        if (arr < 0x10000ULL || arr >= 0x800000000ULL || cnt == 0 || cnt > 5000) continue;
        uint32_t stride = srcs[si].stride;
        for (int i = 0; i < (int)cnt && nb < maxBoxes; i++) {
            uint64_t raw = 0;
            if (!cg_read(arr + (uint64_t)i * stride, &raw, 8)) break;
            uint64_t cc[3] = { raw, 0, 0 };
            if (yh_is_heap(raw)) { cg_read(raw + 0x48, &cc[1], 8); cg_read(raw + 0x328, &cc[2], 8); }
            // v30: 不再只靠 fc==58 过滤——每个候选取坐标，位置合理（贴近相机）即算角色
            for (int k = 0; k < 3; k++) {
                uint64_t p = cc[k];
                if (p < 0x10000000ULL || (p & 3) || p == self) continue;
                int dup = 0;
                for (int d = 0; d < nseen; d++) if (seen[d] == p) dup = 1;
                if (dup) continue;
                float pos[3] = {0};
                if (!cg_read(p + 0xa8, pos, 12)) continue;
                if (!isfinite(pos[0]) || !isfinite(pos[1]) || !isfinite(pos[2])) continue;
                if (fabsf(pos[0] - cpos[0]) > 80000.f || fabsf(pos[1] - cpos[1]) > 80000.f || fabsf(pos[2] - cpos[2]) > 20000.f) continue;
                if (fabsf(pos[0]) < 1.f && fabsf(pos[1]) < 1.f && fabsf(pos[2]) < 1.f) continue;
                if (nseen < 32) seen[nseen++] = p;
            float d[3] = { pos[0] - cpos[0], pos[1] - cpos[1], pos[2] - cpos[2] };
            float df = d[0]*fwd[0] + d[1]*fwd[1] + d[2]*fwd[2];
            if (df < 10.f) continue;
            float dr = d[0]*rgt[0] + d[1]*rgt[1] + d[2]*rgt[2];
            float du = d[0]*upv[0] + d[1]*upv[1] + d[2]*upv[2];
            float bx = SW * 0.5f + dr / df * tf;
            float by = SH * 0.5f - du / df * tf;
            float hd[3] = { d[0], d[1], d[2] + 180.f };
            float hdf = hd[0]*fwd[0] + hd[1]*fwd[1] + hd[2]*fwd[2];
            if (hdf < 10.f) continue;
            float hdu = hd[0]*upv[0] + hd[1]*upv[1] + hd[2]*upv[2];
            float hy = SH * 0.5f - hdu / hdf * tf;
            float h = by - hy;
            if (h < 4.f) h = 4.f;
            float bw = h * 0.5f;
            if (bw < 4.f) bw = 4.f;
            float x0 = bx - bw * 0.5f;
            if (x0 > SW + 60.f || x0 + bw < -60.f) continue;
            out[nb*4+0] = x0; out[nb*4+1] = hy; out[nb*4+2] = bw; out[nb*4+3] = h;
            nb++;
        }
    }
    }
    return nb;
}

#pragma mark - ds_* 包装

void yh_on_kernel_ready(uint64_t base, uint64_t slide) {
    g_kbase = base;
    g_kslide = slide;
    g_ready = 1;
    char b[160];
    snprintf(b, sizeof(b), "[ds] ready base=%#llx slide=%#llx\n", base, slide);
    log_write(b);
}

static int yh_ios_major(void) {
    NSArray<NSString *> *p = [[[UIDevice currentDevice] systemVersion] componentsSeparatedByString:@"."];
    return p.count ? [p[0] intValue] : 0;
}

int ds_run(void) {
    log_write("[ds] enter kexploit\n");

    // KRW backend / kread attempt order (tries every implemented candidate):
    //   1. DopaminePlus AVE (AppleAVE2 CVE-2026-112466 kread / 112470 kwrite)
    //   2. iOS 27.x: Compression decmpfs leak (CVE-2026-132470 / 112411) —
    //      darksword has no offset table for 27.x, so it is skipped there.
    //   3. iOS < 27: legacy darksword/opa334 chain (kexploit_opa334).
    if (dp_ave_run() == 0) {
        yh_on_kernel_ready(0, 0);
        log_write("[ds] KRW backend = DopaminePlus AVE (AppleAVE2)\n");
        return 0;
    }
    log_write("[ds] DopaminePlus AVE backend not ready\n");

    if (yh_ios_major() >= 27) {
        log_write("[ds] iOS 27.x: no darksword offset table — skipping kexploit_opa334\n");
        int leak = decmpfs_kread_probe();
        if (leak > 0) {
            log_write("[ds] Compression decmpfs probe: kernel-ptr-like bytes found (leak only, not kread64)\n");
        } else {
            log_write("[ds] Compression decmpfs probe: no pointer leak seen\n");
        }
        return -1;
    }

    log_write("[ds] falling back to kexploit_opa334\n");
    int rc = kexploit_opa334();
    char b[96];
    snprintf(b, sizeof(b), "[ds] kexploit rc=%d\n", rc);
    log_write(b);
    return rc;
}

int ds_is_ready(void) { return g_ready; }

uint64_t ds_get_kernel_base(void) { return g_kbase; }
uint64_t ds_get_kernel_slide(void) { return g_kslide; }
uint64_t ds_get_rw_socket_pcb(void) { return rwSocketPcb; }

uint64_t ds_kread64(uint64_t addr) {
    if (addr < 0xfffffe0000000000ULL) return 0;
    uint64_t v = 0;
    kreadbuf(addr, &v, 8);
    return v;
}

uint32_t ds_kread32(uint64_t addr) {
    if (addr < 0xfffffe0000000000ULL) return 0;
    uint32_t v = 0;
    kreadbuf(addr, &v, 4);
    return v;
}

void ds_kreadbuf(uint64_t addr, void *buf, uint64_t len) {
    if (addr < 0xfffffe0000000000ULL) { memset(buf, 0, len); return; }
    kreadbuf(addr, buf, len);
}
void ds_kread(uint64_t addr, void *buf, uint64_t len) { kreadbuf(addr, buf, len); }

uint64_t ds_kreadptr(uint64_t addr) { return kread_ptr(addr); }

int ds_kwrite32(uint64_t addr, uint32_t val) {
    kwrite32(addr, val);
    return (ds_kread32(addr) == val) ? 0 : -1;
}

int ds_kwritezoneelement(uint64_t dst, const void *src, uint64_t len) {
    kwrite_zone_element(dst, src, len);
    return 0;
}

int ds_isvalid(uint64_t addr) { return is_kaddr_valid(addr) ? 1 : 0; }
