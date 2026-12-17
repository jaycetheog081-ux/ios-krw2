//
//  yh_kernel.m
//  ios-krw2 / 对照 YH 结构
//

#import <Foundation/Foundation.h>
#import <sys/sysctl.h>
#import <sys/stat.h>
#import <stdarg.h>
#import <string.h>
#import <math.h>

#import "yh_kernel.h"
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
    char b[320];
    extern bool g_RC_verbose;
    g_RC_verbose = false;   // 关掉每页一行的映射日志
    cg_set_soft_scan();     // 扫描期间坏地址只当单次失败，不停用整条读通道

    if (!rwSocketPcb) { log_write("[探测] rwSocketPcb 为空，内核还没就绪\n"); return -1; }
    uint64_t soc = ds_kread64(rwSocketPcb + off_inpcb_inp_socket);
    if (!soc) soc = ds_kread64(rwSocketPcb + 0x28);
    if (!soc) soc = ds_kread64(rwSocketPcb + 0x38);
    uint64_t th  = ds_kread64(soc + off_socket_so_background_thread);
    if (!th) th = ds_kread64(soc + 0x2a8);
    uint64_t tro = ds_kread64(th + off_thread_t_tro);
    uint64_t self = ds_kread64(tro + off_thread_ro_tro_proc);
    snprintf(b, sizeof(b), "[探测] socket=%#llx thread=%#llx tro=%#llx proc=%#llx\n",
             (unsigned long long)soc, (unsigned long long)th,
             (unsigned long long)tro, (unsigned long long)self);
    log_write(b);
    if (!self) { log_write("[探测] 自身进程链断开\n"); return -1; }

    // 从自身进程沿 p_list 双向遍历：只往后走会漏掉排在自身前面的进程
    uint64_t target = 0;
    int n = 0;
    int hit = 0;
    for (int dir = 0; dir < 2 && !target; dir++) {
        uint32_t off = (dir == 0) ? off_proc_p_list_le_next : off_proc_p_list_le_prev;
        uint64_t p = (dir == 0) ? self : ds_kread64(self + off_proc_p_list_le_prev);
        int seen = 0;
        while (p && seen < 800) {
            char cn[32] = {0};
            ds_kreadbuf(p + off_proc_p_name, cn, 32);
            if (0 && seen < 60) {
                // 失败时把前 60 条进程名打进日志，便于核对真实名称
                snprintf(b, sizeof(b), "[ps%s] %s\n", dir ? "P" : "N", cn);
                log_write(b);
            }
            if (cn[0] && (strcasecmp(cn, name) == 0 || strcasestr(cn, name))) {
                target = p;
                hit = 1;
                snprintf(b, sizeof(b), "[探测] 命中进程 %s proc=%#llx\n", cn, (unsigned long long)p);
                log_write(b);
                break;
            }
            p = ds_kread64(p + off);
            seen++;
            n++;
        }
    }
    (void)hit;
    snprintf(b, sizeof(b), "[探测] 扫描 %d 个进程，目标=%#llx\n", n, target);
    log_write(b);
    if (!target) return -2;

    if (!cg_open_proc(target)) { log_write("[探测] 打开目标内存失败\n"); return -3; }

    uint64_t base = cg_unity_base();
    snprintf(b, sizeof(b), "[探测] 主二进制 base=%#llx\n", base);
    log_write(b);

    uint32_t magic = 0;
    if (cg_read(base, &magic, 4)) {
        snprintf(b, sizeof(b), "[探测] 读到文件头 = %#x\n", magic);
        log_write(b);
    } else {
        log_write("[探测] 读文件头失败\n");
        return -4;
    }

    // 段表：__TEXT 用来做 vtable 合法性判断，顺手打进日志
    yh_seg segs[32];
    int nseg = yh_parse_macho(base, segs, 32);
    g_img_lo = base;
    g_img_hi = base + 0x899c000ULL;
    if (nseg > 0) {
        for (int i = 0; i < nseg; i++) {
            uint64_t s = base + (segs[i].vmaddr - 0x100000000ULL);
            if (strcmp(segs[i].name, "__TEXT") == 0) {
                g_img_lo = s;
                g_img_hi = s + segs[i].vmsize;
            } else if (strcmp(segs[i].name, "__DATA") == 0) {
                g_data_lo = s;
                g_data_hi = s + segs[i].vmsize;
                g_bss_lo = s + segs[i].filesize;
                g_bss_hi = s + segs[i].vmsize;
            }
        }
        snprintf(b, sizeof(b), "[段] %d 段 __TEXT=%#llx-%#llx\n",
                 nseg, (unsigned long long)g_img_lo, (unsigned long long)g_img_hi);
        log_write(b);
    } else {
        log_write("[段] 段表解析失败，用 __TEXT 大小 0x899c000 兜底\n");
    }

    // 1.23 SDK 的三个指针偏移（UObjectArray / Engine 在 1.26 里仍然有效）
    const struct { const char *name; uint64_t sdk; } ptrs[] = {
        { "UObjectArray", 0x109a7b4c0ULL },
        { "Engine",       0x109b171c8ULL },
        { "World",        0x113e92db8ULL },
    };
    uint64_t uobjectarray = 0, engine = 0, worldOld = 0;
    for (int i = 0; i < 3; i++) {
        uint64_t off = ptrs[i].sdk - 0x100000000ULL;
        uint64_t v = 0;
        if (cg_read(base + off, &v, 8)) {
            snprintf(b, sizeof(b), "[指针] %s base+%#llx -> %#llx\n",
                     ptrs[i].name, (unsigned long long)off, (unsigned long long)v);
        } else {
            snprintf(b, sizeof(b), "[指针] %s base+%#llx 读失败\n",
                     ptrs[i].name, (unsigned long long)off);
        }
        if (0) log_write(b);
        if (i == 0) uobjectarray = v;
        if (i == 1) engine = v;
        if (i == 2) worldOld = v;
    }
    // 诊断：UObjectArray 按两种布局验一下（多数是 1.26 把全局指针挪了）
    uint64_t tuoaAddr = 0;      // 找到 TUObjectArray 结构体地址（+0 = Objects 指针）
    {
        uint64_t gaddr = base + (0x109a7b4c0ULL - 0x100000000ULL);
        uint64_t chunks = 0;
        uint32_t num = 0;
        int fuObj = 0, tuObj = 0;
        if (uobjectarray) {
            fuObj = yh_objarray_check(uobjectarray, NULL);
            tuObj = yh_tuobj_info(uobjectarray, &chunks, &num);
        }
        snprintf(b, sizeof(b), "[诊断] UObjectArray=%#llx fuobj_ok=%d tuobj_ok=%d\n",
                 (unsigned long long)uobjectarray, fuObj, tuObj);
        if (0) log_write(b);
        if (tuObj) {
            snprintf(b, sizeof(b), "[诊断] TUObjectArray 假设(值即指针): Objects=%#llx Num=%u\n",
                     (unsigned long long)chunks, num);
            if (0) log_write(b);
            tuoaAddr = uobjectarray;
        } else if (fuObj) {
            uint64_t objs = 0; uint32_t n = 0;
            if (cg_read(uobjectarray + 0x10, &objs, 8) && cg_read(uobjectarray + 0x24, &n, 4)) {
                snprintf(b, sizeof(b), "[诊断] FUObjectArray 假设: Objects=%#llx Num=%u\n",
                         (unsigned long long)objs, n);
                if (0) log_write(b);
            }
            tuoaAddr = uobjectarray + 0x10;
        } else {
            // 或者全局处直接就是结构体（值读出来不像指针）
            uint64_t c2 = 0; uint32_t n2 = 0;
            if (yh_tuobj_info(gaddr, &c2, &n2)) {
                snprintf(b, sizeof(b), "[诊断] 全局结构体 TUObjectArray: Objects=%#llx Num=%u\n",
                         (unsigned long long)c2, n2);
                if (0) log_write(b);
                tuoaAddr = gaddr;
            } else if (yh_tuobj_info(gaddr + 0x10, &c2, &n2)) {
                snprintf(b, sizeof(b), "[诊断] 全局结构体 FUObjectArray: Objects=%#llx Num=%u\n",
                         (unsigned long long)c2, n2);
                if (0) log_write(b);
                tuoaAddr = gaddr + 0x10;
            }
        }
    }
    (void)uobjectarray;
    // ---- 1.26：用 IDA 特征码定位到的 GUObjectArray ----
    // iOS_UEDumper 的 DeltaForce profile 的 idaPatterns 在 1.26 CodeV 的
    // __text 里多处命中，ADRP/ADD 都指向镜像地址 0x10a09e200（base+0xa09e200），
    // 即 FUObjectArray 全局；+0x10 是 ObjObjects（TUObjectArray）
    {
        tuoaAddr = 0;   // 旧 1.23 偏移推出来的值不可信，改用下面 1.26 特征码定位的结果
        uint64_t goff = 0x10a09e200ULL - 0x100000000ULL;
        uint64_t g = base + goff;
        uint64_t gval = 0;
        int gv_ok = cg_read(g, &gval, 8);
        snprintf(b, sizeof(b), "[1.26] GUObjectArray base+%#llx -> [g]=%#llx\n",
                 (unsigned long long)goff, (unsigned long long)gval);
        log_write(b);
        uint64_t cands[2] = { g + 0x10, 0 };
        int nc = 1;
        if (gv_ok && yh_heap_norm(gval, &gval)) cands[nc++] = gval + 0x10;
        for (int ci = 0; ci < nc && !tuoaAddr; ci++) {
            uint64_t c2 = 0; uint32_t n2 = 0;
            int ok2 = yh_tuobj_info(cands[ci], &c2, &n2);
            snprintf(b, sizeof(b), "[1.26] 试 TUObjectArray @%#llx -> ok=%d objects=%#llx Num=%u\n",
                     (unsigned long long)cands[ci], ok2, (unsigned long long)c2, n2);
            log_write(b);
            if (ok2) tuoaAddr = cands[ci];
        }
    }
    {
        uint64_t evt = 0;
        int eok = engine ? (cg_read(engine, &evt, 8) && yh_in_text_pac(evt)) : 0;
        snprintf(b, sizeof(b), "[诊断] Engine=%#llx obj_ok=%d vt=%#llx\n",
                 (unsigned long long)engine, eok, (unsigned long long)evt);
        if (0) log_write(b);
    }

    // ---- World：先用旧偏移自校验，不行再从 UEngine 的 WorldContexts 取 ----
    uint64_t world = 0, level = 0;
    if (yh_world_check(worldOld, &level)) {
        world = worldOld;
        log_write("[World] 旧偏移通过自校验\n");
    } else if (yh_is_heap(engine)) {
        uint64_t wctx = 0;
        uint32_t woff = 0, wslot = 0;
        world = yh_world_from_engine(engine, &wctx, &woff, &wslot);
        if (world) {
            snprintf(b, sizeof(b), "[World] Engine+%#x 的 WorldContexts 给出 %#llx（元素内 +%#x）\n",
                     woff, (unsigned long long)world, wslot);
            log_write(b);
            snprintf(b, sizeof(b), "[World] WorldContext=%#llx\n", (unsigned long long)wctx);
            log_write(b);
        }
    }

    if (!world) {
        if (0) log_write("[World] 两份来源都没拿到，改走静态候选表\n");

        // ---- 静态候选：CodeV 里被密集引用、且在加载后立刻被解引用的 __DATA 全局 ----
        // 由离线扫描得到（ADRP+ADD/STR 目标命中数 + 解引用比例 + 调用点散布），
        // 运行时只用结构证据判定，不改任何候选值。
        static const uint32_t kGlobalCand[] = {
            0xa06af48u, 0xa09bec0u, 0xa06fcfau, 0xa09beb0u,
            0xa0a3fd0u, 0xa09bec8u, 0xa06af68u, 0x9dcc8a0u,
            0xa06fa60u, 0xa09bf18u, 0xa09abb0u, 0xa09e210u,
            0xa02a270u, 0xa06fd20u, 0xa0a3da0u, 0xa0a3ea0u,
            0xa002340u, 0xa007080u, 0xa09e200u, 0xa0a3228u,
            0x9e74810u, 0xa140ab8u, 0xa06fb00u, 0xa06fa80u,
            0xa0a3fc8u, 0xa00ef90u, 0xa06fa30u, 0xa00c0f0u,
            0xa06fa70u, 0xa0a3fb8u, 0xa0a3230u, 0xa06fd38u,
            0xa0bbde4u, 0x9ff11a8u, 0xa06fd70u, 0xa0a3fb0u,
            0x9ff115cu, 0xa130fd0u, 0xa0b8c00u, 0xa130f70u,
            0xa007760u, 0xa00c150u, 0xa0a3214u, 0xa00ae60u,
            0xa09af00u, 0xa0a2130u, 0xa09e070u, 0xa06fbc0u,
            0xa002998u, 0xa0a3e54u, 0xa0a3ef0u, 0xa004540u,
            0xa13de08u, 0xa0115b8u, 0xa09e378u, 0xa06fd08u,
            0xa06fd00u, 0xa0a1868u, 0xa004520u, 0xa016228u,
            0xa004570u, 0x9ffac40u, 0xa004560u, 0xa00c018u,
            0xa0a3fa8u, 0xa06fd18u, 0xa09af10u, 0x9f80ab0u,
            0xa015220u, 0xa12f648u, 0xa0078c8u, 0xa1588d0u,
            0xa12ff20u, 0xa011b74u, 0xa011ba4u, 0xa015478u,
            0xa0151f0u, 0xa09aae7u, 0xa015330u, 0xa06faa0u,
            0x9e33a38u, 0xa00c030u, 0x9ec6cb0u, 0xa09c8a0u,
            0xa0a1d08u, 0xa09ae88u, 0x9ff8538u, 0xa002348u,
            0xa09aec8u, 0xa00c060u, 0xa0151e0u, 0x9eb65b8u,
            0xa12e440u, 0xa139130u, 0xa0a1850u, 0xa00c0a8u,
            0x9ff1280u, 0xa12ed70u, 0xa06fac0u, 0xa00c010u,
            0xa13bb20u, 0xa12e0a0u, 0xa0a1a50u, 0xa011b64u,
            0xa004530u, 0x9f2d888u, 0x9d77858u, 0xa09c4c8u,
            0xa12a338u, 0xa06af58u, 0xa09cfb8u, 0xa09aaf8u,
            0xa09c4a8u, 0xa06fb48u, 0xa12e270u, 0xa0b2858u,
            0xa06fb80u, 0x9dc6908u, 0x9dc6f50u, 0xa09e830u,
            0xa011c78u, 0xa0b8de8u, 0xa0106a8u, 0xa12eb78u,
            0xa130f80u, 0xa142a00u, 0x9ff1370u, 0x9dc6d20u,
            0x9dc6dd8u, 0x9ff1288u, 0x9d702f8u, 0xa0a1869u,
            0x9df7c50u, 0xa007088u, 0xa010268u, 0xa131a40u,
            0x9ebf3b8u, 0x9f51828u, 0x9cda170u, 0xa015348u,
            0xa129c90u, 0x9d7c748u, 0xa09ae68u, 0xa0a14d8u,
            0xa130fa0u, 0xa1138b0u, 0xa09c348u, 0xa09af80u,
            0xa09af40u, 0x9d9c8f0u, 0x9ebd860u, 0xa0a1800u,
            0xa0b8fb8u, 0xa0a3cc0u, 0xa007b80u, 0xa09ab50u,
            0xa00c068u, 0x9ee5928u, 0x9ee6ca8u, 0x9ee8028u,
            0x9ee93a8u, 0x9eea728u, 0x9eebaa8u, 0x9eece28u,
            0x9eee1a8u, 0x9dd2a58u, 0xa09c270u, 0xa015338u,
            0xa09aff8u, 0x9ebb748u, 0xa13de28u, 0xa00bfe8u,
            0xa013ec0u, 0xa132f88u, 0xa00c058u, 0x9ff12c0u,
            0xa12ff48u, 0xa0b0520u, 0x9ebbb98u, 0x9f51478u,
            0xa004438u, 0xa132eb8u, 0xa12e438u, 0xa00d200u,
            0x9df74e8u, 0x9dfe810u, 0x9dff3c8u, 0xa12e384u,
            0xa12ed80u, 0xa00c050u, 0xa09aaedu, 0x9ff12a0u,
            0xa06d6f0u, 0x9e33228u, 0xa0a14e8u, 0x9e4c268u,
            0x9ff3418u, 0xa09af90u, 0x9e305e8u, 0xa131a48u,
            0x9ff115du, 0xa09c290u, 0xa09c0d0u, 0x9e03ba8u,
            0x9f379c8u, 0x9d77860u, 0xa09b150u, 0x9dc6f48u,
            0xa010218u, 0xa0102a8u, 0x9ff12d0u, 0x9ffd6b8u,
            0xa00c008u, 0xa130f78u, 0xa00f5c8u, 0xa1319dcu,
            0xa06fb08u, 0xa114dc0u, 0xa0b8ef0u, 0x9da7548u,
            0xa015df8u, 0xa1198c0u, 0xa12eab4u, 0xa157e88u,
            0xa1588d8u, 0xa00b340u, 0xa00c040u, 0x9fc76f8u,
            0x9ff12b0u, 0xa00cba0u, 0xa0b8ee8u, 0xa11feb0u,
            0xa09aae8u, 0xa00b118u, 0xa0a442eu, 0xa010378u,
            0xa06af84u, 0x9dded40u, 0xa130f90u, 0xa1425e8u,
            0xa099f80u, 0x9f31600u, 0xa09e848u, 0xa0151d0u,
            0xa12fdc0u, 0x9dafc50u, 0x9f18ab8u, 0xa13fa78u,
            0x9e331d8u, 0xa06fae0u, 0xa0b96b8u, 0xa0106d8u,
            0xa010d20u, 0x9fa7748u, 0xa00ae58u, 0xa09e1c8u,
            0xa140400u, 0x9dc42c8u, 0x9dd80c8u, 0x9dfa0c0u,
            0x9dfa0c8u, 0xa0a1860u, 0x9eb8e58u, 0xa0a3160u,
            0xa079d88u, 0x9d70830u, 0xa09ca98u, 0xa0bc9b8u,
            0x9d66bc0u, 0xa06fc48u, 0x9ebf3c0u, 0x9ebd110u,
            0x9ec8da0u, 0xa06fb58u, 0xa00c0f8u, 0xa010220u,
            0xa11fec8u, 0x9f31190u, 0x9d84ea0u, 0x9dfde98u,
            0x9e5ca38u, 0xa09e178u, 0x9f2e770u, 0xa139138u,
            0xa0045a0u, 0xa0a186au, 0x9dcc8a8u, 0xa12e370u,
            0xa142598u, 0x9ff12f0u, 0xa0b8f18u, 0xa00bfd8u,
            0xa010318u, 0xa09cac0u, 0xa0da5c0u, 0xa004580u,
            0xa09c010u, 0xa09bff0u, 0x9df5918u, 0x9dfbf48u,
            0x9e2fa60u, 0x9e2fa68u, 0xa12e750u, 0xa0079e8u,
            0xa09c190u, 0x9df5910u, 0x9df89f8u, 0xa130fa8u,
            0xa11bee0u, 0xa0a09c0u, 0xa12e3a0u, 0xa007ac8u,
            0x9da86f8u, 0x9df7a68u, 0x9df7a70u, 0x9e5d2a8u,
            0xa0029f8u, 0xa00c028u, 0xa09c0f0u, 0xa12e398u,
            0x9dff370u, 0xa140050u, 0x9dbbf00u, 0xa00f688u,
            0xa010388u, 0xa010678u, 0x9df92f0u, 0x9df92f8u,
            0x9e00368u, 0x9e23348u, 0xa09af30u, 0xa0a3efcu,
            0x9f30bd0u, 0x9f75298u, 0x9ff3420u, 0xa12e950u,
            0xa0078e8u, 0xa007938u, 0xa12eda0u, 0xa00c020u,
            0x9dff378u, 0x9dff3a8u, 0x9dff3f8u, 0x9dff3c0u,
            0xa09ca70u, 0xa12e258u, 0xa140860u, 0x9ff12a8u,
            0x9d99548u, 0x9da1b90u, 0x9dcb350u, 0x9dff580u,
            0xa015e40u, 0xa0b96dcu, 0xa0bb3d0u, 0xa12f650u,
            0xa140aa0u, 0x9ffa840u, 0xa099f90u, 0xa00ae20u,
            0xa09aea8u, 0xa0a3cd4u, 0xa0b8fd8u, 0xa004550u,
            0xa006fd0u, 0x9d8ffb0u, 0xa00bfb0u, 0xa09e778u,
            0xa0a1274u, 0x9fbd988u, 0xa0029a0u, 0xa002ac8u,
            0xa002b28u, 0x9e34e98u, 0xa0a3de8u, 0x9ec79e0u,
            0xa140a98u, 0xa12e320u, 0xa00d390u, 0xa06fab0u,
            0x9dffcd0u, 0x9dffcd8u, 0x9e31ca8u, 0x9ea3290u,
            0x9f36c08u, 0x9f46678u, 0x9fb5510u, 0xa004590u,
            0xa002a78u, 0xa002c18u, 0xa002bc8u, 0xa09cab4u,
            0xa0102d8u, 0xa010860u, 0x9e747f8u, 0xa09c1f0u,
            0xa1319e4u, 0x9df87e0u, 0x9df87e8u, 0xa09cab8u,
            0x9ea5930u, 0xa0b8c18u, 0x9ecded0u, 0x9fa2718u,
            0x9ff1ac8u, 0xa002ad8u, 0xa12ff40u, 0xa00e4a8u,
            0x9ea55a8u, 0xa0bad58u, 0x9ff14b0u, 0xa138da0u,
            0xa09ca90u, 0xa09c8a8u, 0xa0b8c28u, 0x9f2a570u,
            0xa09aaf3u, 0xa0a3ef4u, 0xa015210u, 0xa09cb80u,
            0xa12a0c8u, 0xa137164u, 0x9ff11e8u, 0x9ff2b78u,
            0x9cda398u, 0x9cddb28u, 0x9d68870u, 0x9d68d50u,
            0xa132ec4u, 0x9da96a8u, 0xa00cd34u, 0xa010298u,
            0x9e02768u, 0x9e59d38u, 0x9e5ca70u, 0x9e6e3c8u,
            0xa0a321cu, 0xa0b8fe0u, 0xa00bfb8u, 0x9da7950u,
            0xa00cb98u, 0xa00f5d8u, 0x9df83d0u, 0xa09e370u,
            0xa0bc998u, 0x9f18ac0u, 0x9f16d48u, 0xa12a370u,
            0xa132f90u, 0x9fad760u, 0xa158e04u, 0x9db8f48u,
            0xa12e38cu, 0xa157990u, 0x9dfec38u, 0x9e004f8u,
            0xa1583a0u, 0xa016230u, 0xa0a19e0u, 0x9ebe720u,
        };
        uint64_t objArr = 0;
        int nHeap = 0, nObj = 0, nArr = 0;
        for (size_t i = 0; i < sizeof(kGlobalCand) / sizeof(kGlobalCand[0]) && !world && !objArr; i++) {
            uint64_t slot = base + kGlobalCand[i];
            uint64_t v = 0;
            if (!cg_read(slot, &v, 8)) continue;
            if (v < 0x280000000ULL || v >= 0x500000000ULL || (v & 7)) continue;
            nHeap++;
            snprintf(b, sizeof(b), "[候选] +%#llx -> %#llx\n",
                     (unsigned long long)kGlobalCand[i], (unsigned long long)v);
            if (0) log_write(b);

            uint64_t vtb = 0;
            int rdVt = cg_read(v, &vtb, 8);
            uint64_t vtbx = rdVt ? xpaci(vtb) : 0;
            int isObj = rdVt && yh_in_text_pac(vtb);
            if (nHeap <= 5) {
                snprintf(b, sizeof(b), "[诊断] 候选 %#llx: vt=%#llx xpaci=%#llx text=%d\n",
                         (unsigned long long)v, (unsigned long long)vtb,
                         (unsigned long long)vtbx, isObj);
                if (0) log_write(b);
            }
            if (isObj) {
                nObj++;
                if (yh_world_check(v, &level)) {
                    world = v;
                    snprintf(b, sizeof(b), "[命中] 槽 +%#llx 是 World %#llx level=%#llx\n",
                             (unsigned long long)kGlobalCand[i], (unsigned long long)v,
                             (unsigned long long)level);
                    if (0) log_write(b);
                    break;
                }
                continue;
            }
            uint64_t chunks = 0;
            if (yh_objarray_check(v, &chunks)) {
                objArr = v;
                nArr++;
                snprintf(b, sizeof(b), "[命中] 槽 +%#llx 是 UObjectArray %#llx ObjObjects=%#llx\n",
                         (unsigned long long)kGlobalCand[i], (unsigned long long)v,
                         (unsigned long long)chunks);
                if (0) log_write(b);
            }
        }
        snprintf(b, sizeof(b), "[候选] 结束：堆值 %d 个，像对象 %d 个，对象数组 %d 个\n", nHeap, nObj, nArr);
        if (0) log_write(b);

        // 拿到对象数组就直接在里面找 World（元素 0x18，对象指针在 +0）
        if (!world && objArr) {
            uint64_t chunk0 = 0;
            if (cg_read(objArr + 0x10, &chunk0, 8) && yh_is_heap(chunk0)) {
                uint64_t items = 0;
                if (cg_read(chunk0, &items, 8) && yh_is_heap(items)) {
                    uint8_t it[0x80 * 0x18];
                    if (cg_read(items, it, sizeof(it))) {
                        for (int i = 0; i < 0x80 && !world; i++) {
                            uint64_t o = yle64(it + i * 0x18);
                            if (!o) continue;
                            if (yh_world_check(o, &level)) {
                                world = o;
                                snprintf(b, sizeof(b), "[对象] 第 %d 个对象判为 World=%#llx\n", i, (unsigned long long)o);
                                log_write(b);
                            }
                        }
                    }
                }
            }
        }

        // 候选表没中，用 UObjectArray 按结构自校验找 World（不依赖写死偏移）
        if (!world && tuoaAddr) {
            uint64_t lvl2 = 0;
            uint32_t scanned = 0;
            uint64_t w2 = yh_world_from_tuobjectarray(tuoaAddr, &lvl2, &scanned);
            if (w2) {
                world = w2;
                level = lvl2;
                snprintf(b, sizeof(b), "[命中] UObjectArray 里找到 World=%#llx level=%#llx（扫了 %u 个）\n",
                         (unsigned long long)world, (unsigned long long)level, scanned);
                log_write(b);
            }
        }

        // 最后兜底：扫 __DATA 段的全局指针
        if (!world) {
            uint64_t lv3 = 0, slot3 = 0;
            uint64_t w3 = yh_world_from_dataseg(&lv3, &slot3);
            if (w3) {
                world = w3;
                level = lv3;
                snprintf(b, sizeof(b), "[命中] 全局扫描找到 World=%#llx level=%#llx 槽=%#llx（base+%#llx）\n",
                         (unsigned long long)world, (unsigned long long)level,
                         (unsigned long long)slot3, (unsigned long long)(slot3 - base));
                log_write(b);
            }
        }

        if (!world) {
            uint64_t rp = 0, rf = 0;
            rc_read_stats(&rp, &rf);
            snprintf(b, sizeof(b), "[World] 候选表里没有命中（页=%llu 失败=%llu）\n",
                     (unsigned long long)rp, (unsigned long long)rf);
            log_write(b);
            return 0;
        }
    }

    snprintf(b, sizeof(b), "[世界] World=%#llx PersistentLevel=%#llx\n",
             (unsigned long long)world, (unsigned long long)level);
    log_write(b);

    if (tuoaAddr) yh_class_histogram(tuoaAddr);
    if (tuoaAddr) {
        uint64_t wcls = 0;
        if (cg_read(world + 0x10, &wcls, 8) && wcls) yh_world_siblings(tuoaAddr, wcls);
        uint64_t lcls = 0;
        if (cg_read(level + 0x10, &lcls, 8) && lcls) yh_level_instances(tuoaAddr, lcls);
        yh_scan_obj_arrays(tuoaAddr);
    }

    // ---- 诊断：dump World / Level / NetDriver 头部，方便对照 1.26 的结构 ----
    {
        uint64_t buf[32] = {0};
        if (cg_read(world, buf, sizeof(buf))) {
            for (int i = 0; i < 32; i += 4) {
                snprintf(b, sizeof(b), "[Wd] +%02x: %#llx %#llx %#llx %#llx\n", i * 8,
                         (unsigned long long)buf[i], (unsigned long long)buf[i + 1],
                         (unsigned long long)buf[i + 2], (unsigned long long)buf[i + 3]);
                if (0) log_write(b);
            }
        }
        if (cg_read(level, buf, sizeof(buf))) {
            for (int i = 0; i < 32; i += 4) {
                snprintf(b, sizeof(b), "[Ld] +%02x: %#llx %#llx %#llx %#llx\n", i * 8,
                         (unsigned long long)buf[i], (unsigned long long)buf[i + 1],
                         (unsigned long long)buf[i + 2], (unsigned long long)buf[i + 3]);
                if (0) log_write(b);
            }
        }
        // 0x100 ~ 0x200：World 的 GameState(1.25 SDK +0x1C0) 等字段在这里
        {
            uint64_t w2[32] = {0};
            if (cg_read(world + 0x100, w2, sizeof(w2))) {
                for (int i = 0; i < 32; i += 4) {
                    snprintf(b, sizeof(b), "[Wd2] +%03x: %#llx %#llx %#llx %#llx\n", 0x100 + i * 8,
                             (unsigned long long)w2[i], (unsigned long long)w2[i + 1],
                             (unsigned long long)w2[i + 2], (unsigned long long)w2[i + 3]);
                    if (0) log_write(b);
                }
            }
            if (cg_read(level + 0x100, w2, sizeof(w2))) {
                for (int i = 0; i < 32; i += 4) {
                    snprintf(b, sizeof(b), "[Ld2] +%03x: %#llx %#llx %#llx %#llx\n", 0x100 + i * 8,
                             (unsigned long long)w2[i], (unsigned long long)w2[i + 1],
                             (unsigned long long)w2[i + 2], (unsigned long long)w2[i + 3]);
                    if (0) log_write(b);
                }
            }
        }
        uint64_t nd0 = 0;
        if (cg_read(world + 0x38, &nd0, 8) && nd0) {
            uint64_t nvt = 0;
            int nok = cg_read(nd0, &nvt, 8) && yh_in_text_pac(nvt);
            snprintf(b, sizeof(b), "[Nd] ptr=%#llx vt=%#llx obj_ok=%d\n",
                     (unsigned long long)nd0, (unsigned long long)nvt, nok);
            if (0) log_write(b);
            if (nok) {
                uint64_t nb[8] = {0};
                if (cg_read(nd0, nb, sizeof(nb))) {
                    snprintf(b, sizeof(b), "[Nd] +00: %#llx %#llx %#llx %#llx %#llx %#llx %#llx %#llx\n",
                             (unsigned long long)nb[0], (unsigned long long)nb[1],
                             (unsigned long long)nb[2], (unsigned long long)nb[3],
                             (unsigned long long)nb[4], (unsigned long long)nb[5],
                             (unsigned long long)nb[6], (unsigned long long)nb[7]);
                    if (0) log_write(b);
                }
            }
        }
    }

    // ---- Actors ----
    uint32_t actOff = 0, actCnt = 0;
    uint64_t actPtr = 0;
    int actMode = 0;    // 1 = 直接对象指针数组；2 = NetDriver 条目数组（stride 0x10，actor 在 entry+0x48）
    if (yh_actors_from_level(level, &actOff, &actPtr, &actCnt)) {
        actMode = 1;
        snprintf(b, sizeof(b), "[世界] Actors level+%#x ptr=%#llx count=%u\n",
                 actOff, (unsigned long long)actPtr, actCnt);
        log_write(b);
    }
    if (!actMode) {
        // 1.25 SDK: UWorld::WorldActorsArray = 0x98, Count = 0xA0；范围放宽到 0x200
        for (uint32_t o = 0x28; o <= 0x900; o += 8) {
            uint64_t arr = 0; uint32_t cnt = 0;
            if (yh_obj_array_header(world + o, &arr, &cnt)) {
                actOff = o; actPtr = arr; actCnt = cnt; actMode = 1;
                snprintf(b, sizeof(b), "[世界] World+%#x 直接对象数组 ptr=%#llx count=%u\n",
                         actOff, (unsigned long long)actPtr, actCnt);
                log_write(b);
                break;
            }
        }
    }
    if (1) {
        // world 上世界数组 near-miss 诊断（cnt>=1 且首元素是对象就记；不管 level 有没有命中都跑）
        int nlog = 0;
        for (uint32_t o = 0x28; o <= 0x900 && nlog < 6; o += 8) {
            uint64_t ptr = 0; uint32_t cnt = 0;
            if (!cg_read(world + o, &ptr, 8) || !cg_read(world + o + 8, &cnt, 4)) continue;
            if (!yh_is_heap(ptr) || cnt == 0 || cnt > 4096) continue;
            uint64_t h = 0;
            if (!cg_read(ptr, &h, 8)) continue;
            if (!h || !yh_obj_ok(h)) continue;
            nlog++;
            uint64_t hcls = 0, hname = 0;
            cg_read(h + 0x10, &hcls, 8);
            cg_read(h + 0x18, &hname, 8);
            snprintf(b, sizeof(b), "[WdArray] +%#x ptr=%#llx cnt=%u head0=%#llx cls=%#llx name=%#llx\n",
                     o, (unsigned long long)ptr, cnt, (unsigned long long)h,
                     (unsigned long long)hcls, (unsigned long long)hname);
            log_write(b);
        }
    }
    if (!actMode) {
        uint64_t nd = 0;
        int ndok = cg_read(world + 0x38, &nd, 8) && yh_heap_norm(nd, &nd);
        if (ndok) {
            snprintf(b, sizeof(b), "[世界] NetDriver=%#llx\n", (unsigned long long)nd);
            log_write(b);
            for (uint32_t o = 0; o < 0x1000; o += 8) {
                uint64_t arr = 0; uint32_t cnt = 0;
                if (yh_actor_entry_header(nd + o, &arr, &cnt)) {
                    actOff = o; actPtr = arr; actCnt = cnt; actMode = 2;
                    snprintf(b, sizeof(b), "[世界] NetDriver+%#x 条目数组 ptr=%#llx count=%u\n",
                             actOff, (unsigned long long)actPtr, actCnt);
                    log_write(b);
                    break;
                }
            }
            if (!actMode) {
                // 也可能是直接对象指针数组
                for (uint32_t o = 0; o < 0x1000; o += 8) {
                    uint64_t arr = 0; uint32_t cnt = 0;
                    if (yh_obj_array_header(nd + o, &arr, &cnt)) {
                        actOff = o; actPtr = arr; actCnt = cnt; actMode = 1;
                        snprintf(b, sizeof(b), "[世界] NetDriver+%#x 直接对象数组 ptr=%#llx count=%u\n",
                                 actOff, (unsigned long long)actPtr, actCnt);
                        log_write(b);
                        break;
                    }
                }
            }
        } else {
            snprintf(b, sizeof(b), "[世界] World+0x38 不是 NetDriver（%#llx）\n", (unsigned long long)nd);
            log_write(b);
        }
    }
    if (!actMode) {
        log_write("[世界] 没找到 Actors（level 0x28~0x1200 / world 0x28~0x900 / NetDriver 两种数组 0~0x1000 都试过）\n");
        return 0;
    }

    uint32_t limit = actCnt;
    if (limit > 400) limit = 400;
    uint64_t *actors = calloc(limit, sizeof(uint64_t));
    if (!actors) return 0;
    if (actMode == 1) {
        if (!cg_read(actPtr, actors, (uint64_t)limit * 8)) {
            log_write("[世界] 读 Actors 数组失败\n");
            free(actors);
            return 0;
        }
    } else {
        uint32_t ok = 0;
        for (uint32_t i = 0; i < limit; i++) {
            uint64_t e = 0, act = 0;
            if (!cg_read(actPtr + (uint64_t)i * 0x10, &e, 8) || !yh_is_heap(e)) continue;
            if (!cg_read(e + 0x48, &act, 8) || !yh_obj_ok(act)) continue;
            actors[i] = act;
            ok++;
        }
        snprintf(b, sizeof(b), "[世界] 从条目数组解出 %u 个 actor\n", ok);
        log_write(b);
    }

    // 看看 actors 列表里的对象到底长啥样（类、FName 索引）
    for (uint32_t i = 0; i < limit && i < 4; i++) {
        uint64_t o = actors[i];
        if (!o) continue;
        uint64_t vt = 0, cls = 0, nm = 0, f30 = 0;
        cg_read(o, &vt, 8);
        cg_read(o + 0x10, &cls, 8);
        cg_read(o + 0x18, &nm, 8);
        cg_read(o + 0x30, &f30, 8);
        snprintf(b, sizeof(b), "[Actor] #%u o=%#llx vt=%#llx cls=%#llx name=%#llx +30=%#llx\n",
                 i, (unsigned long long)o, (unsigned long long)vt, (unsigned long long)cls,
                 (unsigned long long)nm, (unsigned long long)f30);
        log_write(b);
    }

    // ---- 相机：WorldContext -> GameInstance -> LocalPlayers -> PC -> PCM（全是 SDK 结构偏移）----
    uint64_t pcm = 0, pc = 0, lp = 0, gi = 0, wctx = 0;
    if (yh_is_heap(engine)) {
        uint32_t woff = 0, wslot = 0;
        uint64_t w2 = yh_wctx_for_world(engine, world, &wctx, &woff, &wslot);
        if (w2 && wctx) {
            snprintf(b, sizeof(b), "[相机链] WorldContext=0x%llx（Engine+%#x，元素内 +%#x）\n",
                     (unsigned long long)wctx, woff, wslot);
            log_write(b);
        }
    }
    if (wctx) {
        // FWorldContext::OwningGameInstance = 0x218
        if (!cg_read(wctx + 0x218, &gi, 8) || !yh_is_heap(gi)) gi = 0;
        snprintf(b, sizeof(b), "[相机链] GameInstance=%#llx\n", (unsigned long long)gi);
        log_write(b);
    }
    if (gi) {
        uint64_t lpArr = 0;
        uint32_t lpNum = 0;
        // UGameInstance::LocalPlayers = 0x38
        if (cg_read(gi + 0x38, &lpArr, 8) && cg_read(gi + 0x40, &lpNum, 4) &&
            yh_is_heap(lpArr) && lpNum >= 1 && lpNum <= 8) {
            // UPlayer::PlayerController = 0x30，APlayerController::PlayerCameraManager = 0x360
            if (cg_read(lpArr, &lp, 8) && yh_is_heap(lp) &&
                cg_read(lp + 0x30, &pc, 8) && yh_is_heap(pc) &&
                cg_read(pc + 0x360, &pcm, 8) && yh_is_heap(pcm)) {
                snprintf(b, sizeof(b), "[相机链] LocalPlayer=%#llx PC=%#llx PCM=%#llx\n",
                         (unsigned long long)lp, (unsigned long long)pc, (unsigned long long)pcm);
                log_write(b);
            } else {
                snprintf(b, sizeof(b), "[相机链] LocalPlayer/PC/PCM 有一环是空（lp=%#llx pc=%#llx pcm=%#llx）\n",
                         (unsigned long long)lp, (unsigned long long)pc, (unsigned long long)pcm);
                log_write(b);
            }
        } else {
            snprintf(b, sizeof(b), "[相机链] GameInstance.LocalPlayers 读不出（arr=%#llx num=%u）\n",
                     (unsigned long long)lpArr, lpNum);
            log_write(b);
        }
    }

    // ---- 相机 POV ----
    float loc[3], rot[3], fov = 0;
    int gotPov = 0;
    if (pcm) {
        gotPov = yh_pov_ok(pcm + 0x340 + 0x10, loc, rot, &fov);
        if (!gotPov) gotPov = yh_pov_ok(pcm + 0x950 + 0x10, loc, rot, &fov);
    }

    // ---- 兜底：只探前 32 个 actor 的 +0xB0（SGCameraManager），控制映射次数 ----
    uint64_t local = 0;
    if (!gotPov) {
        uint32_t scanN = limit < 32 ? limit : 32;
        for (uint32_t i = 0; i < scanN; i++) {
            uint64_t q = 0;
            if (!actors[i]) continue;
            if (!cg_read(actors[i] + 0xB0, &q, 8) || !yh_is_heap(q)) continue;
            if (!yh_pov_ok(q + 0x340 + 0x10, loc, rot, &fov)) continue;
            local = actors[i];
            pcm = q;
            gotPov = 1;
            snprintf(b, sizeof(b), "[本地] actor=%#llx（第 %u 个）cameraMgr=%#llx\n",
                     (unsigned long long)local, i, (unsigned long long)pcm);
            log_write(b);
            break;
        }
        if (!gotPov) {
            snprintf(b, sizeof(b), "[本地] 前 %u 个 actor 里没有带相机的\n", scanN);
            log_write(b);
        }
    }

    if (gotPov) {
        snprintf(b, sizeof(b), "[相机] POV=%#llx loc=(%.1f, %.1f, %.1f) rot=(%.2f, %.2f, %.2f) fov=%.1f\n",
                 (unsigned long long)(pcm + 0x340 + 0x10),
                 loc[0], loc[1], loc[2], rot[0], rot[1], rot[2], fov);
        log_write(b);
    }

    free(actors);

    uint64_t rdPages = 0, rdFails = 0;
    rc_read_stats(&rdPages, &rdFails);
    snprintf(b, sizeof(b), "[读统计] 页=%llu 失败=%llu\n",
             (unsigned long long)rdPages, (unsigned long long)rdFails);
    log_write(b);
    return 0;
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

int ds_run(void) {
    log_write("[ds] enter kexploit\n");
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
