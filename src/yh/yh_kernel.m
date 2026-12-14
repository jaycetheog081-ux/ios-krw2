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

#pragma mark - 目标进程探测（自发现，不再依赖 SDK 绝对地址）

// 1.23 SDK 给的 World=0x113e92db8 / Names=0x10f45c000，在 1.26 的镜像里
// 已经落在 __TEXT(0x899c000) 之外，读出来是别的映射（字符串 / 0）。
// 所以这两个不走静态偏移，改成扫 __DATA：
//   UWorld   : 槽里是堆对象指针，对象 vtable 在 __TEXT，+0x30 的 level 里回指自己
//   FNamePool: 槽里是堆指针，目标块首是 FNameEntry "None"、"ByteProperty" ...
// UObjectArray(0x9a7b4c0) / Engine(0x9b171c8) 落在 __DATA 内、读出来是合法堆指针，保留作参考。

#define YHPAGE     0x4000ULL
#define YH_HEAP_HI 0x800000000ULL

static uint8_t g_scanpg[0x4000];

static uint64_t yle64(const void *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static uint32_t yle32(const void *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint16_t yle16(const void *p) { uint16_t v; memcpy(&v, p, 2); return v; }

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
    return v && !(v & 7) && v > g_img_hi && v < YH_HEAP_HI;
}

static int yh_in_text(uint64_t v)
{
    return v >= g_img_lo && v < g_img_hi;
}

// 对象头：vtable 指回 __TEXT
static int yh_obj_ok(uint64_t o)
{
    uint64_t vt = 0;
    if (!yh_is_heap(o)) return 0;
    if (!cg_read(o, &vt, 8)) return 0;
    return yh_in_text(vt);
}

#pragma mark FNamePool

static int      g_pool_ok = 0;
static uint64_t g_pool_blocks = 0;

// FNameEntry：bit0 = UTF-16，bit1..5 = hash，bit6..15 = 长度
static int yh_entry_ascii(const uint8_t *p, int *lenOut)
{
    uint16_t h = yle16(p);
    if (h & 1) return 0;
    int len = h >> 6;
    if (len < 1 || len > 250) return 0;
    for (int i = 0; i < len; i++) {
        unsigned char c = p[2 + i];
        if (c < 0x20 || c > 0x7e) return 0;
    }
    *lenOut = len;
    return 1;
}

// 块首必须是 "None"、"ByteProperty"...，这是 FNamePool 的固定开头
static int yh_pool_head(uint64_t blk, char *preview, size_t plen)
{
    uint8_t b[96];
    int l0 = 0, l1 = 0, l2 = 0;
    if (!yh_is_heap(blk)) return 0;
    if (!cg_read(blk, b, sizeof(b))) return 0;
    if (!yh_entry_ascii(b, &l0) || l0 != 4 || memcmp(b + 2, "None", 4) != 0) return 0;
    int o1 = (2 + l0 + 1) & ~1;
    if (!yh_entry_ascii(b + o1, &l1) || l1 < 4 || l1 > 48) return 0;
    int o2 = o1 + ((2 + l1 + 1) & ~1);
    if (!yh_entry_ascii(b + o2, &l2) || l2 < 3 || l2 > 48) return 0;
    if (preview && plen > 4) {
        snprintf(preview, plen, "%.*s / %.*s / %.*s", l0, (const char *)b + 2,
                 l1, (const char *)b + o1 + 2, l2, (const char *)b + o2 + 2);
    }
    return 1;
}

static char *yh_name(uint32_t idx, char *out, size_t outlen)
{
    uint64_t blk = 0;
    uint8_t e[256];
    size_t j = 0;
    if (!g_pool_ok || !out || outlen < 2) return NULL;
    if (!cg_read(g_pool_blocks + (uint64_t)(idx >> 16) * 8ULL, &blk, 8) || !blk) return NULL;
    if (!cg_read(blk + (uint64_t)(idx & 0xffff) * 2ULL, e, sizeof(e))) return NULL;
    uint16_t h = yle16(e);
    int len = h >> 6;
    if (h & 1) {
        if (len < 1 || len > 100) return NULL;
        for (int i = 0; i < len && j + 1 < outlen; i++) {
            char c = (char)e[2 + 2 * i];
            out[j++] = (c < 0x20 || c > 0x7e) ? '?' : c;
        }
    } else {
        if (len < 1 || len > 200) return NULL;
        for (int i = 0; i < len && j + 1 < outlen; i++) {
            char c = (char)e[2 + i];
            out[j++] = (c < 0x20 || c > 0x7e) ? '?' : c;
        }
    }
    out[j] = 0;
    return out;
}

// 对象名（NamePrivate.ComparisonIndex）
static const char *yh_obj_name(uint64_t o, char *buf, size_t len)
{
    uint32_t idx = 0;
    if (!g_pool_ok || !cg_read(o + 0x18, &idx, 4)) return "?";
    if (!yh_name(idx, buf, len)) return "?";
    return buf;
}

#pragma mark UWorld 打分

// 0 不像；1 对象合法；2 带合法 level；10 level 里回指 world（UWorld 特征）
static int yh_world_score(uint64_t o, uint64_t *lvlOut, uint64_t *clsOut)
{
    uint64_t cls = 0, lvl = 0, cvt = 0;
    if (!yh_obj_ok(o)) return 0;
    if (!cg_read(o + 0x10, &cls, 8) || !yh_is_heap(cls)) return 0;
    if (!cg_read(cls, &cvt, 8) || !yh_in_text(cvt)) return 0;
    if (clsOut) *clsOut = cls;
    if (!cg_read(o + 0x30, &lvl, 8) || !yh_obj_ok(lvl)) return 1;
    if (lvlOut) *lvlOut = lvl;
    uint8_t lb[0x400];
    if (!cg_read(lvl, lb, sizeof(lb))) return 1;
    for (size_t i = 0; i + 8 <= sizeof(lb); i += 8) {
        if (yle64(lb + i) == o) return 10;
    }
    return 2;
}

typedef struct {
    uint64_t world, worldSlot, worldCls;
    int      worldScore;
    int      worldHits;
    uint64_t pool, poolSlot;
    int      poolOk;
    uint64_t cand[8];
    int      candSc[8];
    int      nCand;
} yh_scanres;

static void yh_scan_slots(uint64_t start, uint64_t end, yh_scanres *r, int *pages, int *fails)
{
    uint64_t p = start & ~(YHPAGE - 1);
    uint64_t stop = end;
    for (; p < stop; p += YHPAGE) {
        if (!cg_read(p, g_scanpg, YHPAGE)) { (*fails)++; continue; }
        (*pages)++;
        uint64_t lim = YHPAGE;
        if (p + lim > stop) lim = stop - p;
        for (uint64_t o = 0; o + 8 <= lim; o += 8) {
            uint64_t v = yle64(g_scanpg + o);
            if (!yh_is_heap(v)) continue;
            if (!r->poolOk && yh_pool_head(v, NULL, 0)) {
                r->poolOk = 1;
                r->pool = v;
                r->poolSlot = p + o;
            }
            if (r->worldScore < 10) {
                int sc = yh_world_score(v, NULL, NULL);
                if (sc > 0) r->worldHits++;
                if (sc > r->worldScore) {
                    r->worldScore = sc;
                    r->world = v;
                    r->worldSlot = p + o;
                }
                if (sc >= 2 && r->nCand < 8) {
                    r->cand[r->nCand] = v;
                    r->candSc[r->nCand] = sc;
                    r->nCand++;
                }
            }
        }
    }
}

#pragma mark 世界链

static int yh_find_level(uint64_t world, uint32_t *outOff, uint64_t *outLevel)
{
    for (uint32_t o = 0x20; o <= 0x80; o += 8) {
        uint64_t q = 0;
        if (!cg_read(world + o, &q, 8) || !yh_obj_ok(q)) continue;
        uint8_t lb[0x400];
        if (!cg_read(q, lb, sizeof(lb))) continue;
        for (size_t i = 0; i + 8 <= sizeof(lb); i += 8) {
            if (yle64(lb + i) == world) {
                *outOff = o;
                *outLevel = q;
                return 1;
            }
        }
    }
    return 0;
}

static int yh_find_actors(uint64_t level, uint32_t *outOff, uint64_t *outPtr, uint32_t *outCnt)
{
    uint32_t bestOff = 0, bestCnt = 0;
    uint64_t bestPtr = 0;
    int best = -1;
    for (uint32_t o = 0x20; o < 0x800; o += 8) {
        uint64_t ptr = 0;
        uint32_t cnt = 0, cap = 0;
        if (!cg_read(level + o, &ptr, 8)) continue;
        if (!cg_read(level + o + 8, &cnt, 4)) continue;
        if (!cg_read(level + o + 12, &cap, 4)) continue;
        if (!yh_is_heap(ptr) || cnt == 0 || cnt > 30000 || cap < cnt || cap > 0x40000) continue;
        uint8_t arr[0x100];
        if (!cg_read(ptr, arr, sizeof(arr))) continue;
        int probe = (int)(sizeof(arr) / 8);
        if ((uint32_t)probe > cnt) probe = (int)cnt;
        int good = 0;
        for (int i = 0; i < probe; i++) {
            uint64_t e = yle64(arr + i * 8);
            if (e && yh_obj_ok(e)) good++;
        }
        if (good >= 3 && good > best) {
            best = good;
            bestOff = o;
            bestPtr = ptr;
            bestCnt = cnt;
        }
    }
    if (best < 0) return 0;
    *outOff = bestOff;
    *outPtr = bestPtr;
    *outCnt = bestCnt;
    return 1;
}

static float yhf(const void *p)
{
    float f;
    memcpy(&f, p, 4);
    return f;
}

static int yh_pov_ok(uint64_t pov, float outLoc[3], float outRot[3], float *outFov)
{
    uint8_t b[0x40];
    if (!cg_read(pov, b, sizeof(b))) return 0;
    float x = yhf(b + 0x0), y = yhf(b + 0x4), z = yhf(b + 0x8);
    float p = yhf(b + 0x18), ya = yhf(b + 0x1c), r = yhf(b + 0x20);
    float fov = yhf(b + 0x24);
    if (!(fov > 5.f && fov < 170.f)) return 0;
    if (!(fabsf(x) < 1e6f && fabsf(y) < 1e6f && fabsf(z) < 1e6f)) return 0;
    if (!(fabsf(p) < 400.f && fabsf(ya) < 400.f && fabsf(r) < 400.f)) return 0;
    outLoc[0] = x; outLoc[1] = y; outLoc[2] = z;
    outRot[0] = p; outRot[1] = ya; outRot[2] = r;
    *outFov = fov;
    return 1;
}

typedef struct { char name[48]; int cnt; } yh_clsrec;

// POV 自发现：先用 SDK 的 0x340+0x10，再按 FMinimalViewInfo 的特征扫相机管理器
static uint32_t g_pov_off = 0;

static int yh_find_pov(uint64_t pcm, uint32_t *outOff, float loc[3], float rot[3], float *fov)
{
    static const uint32_t known[2] = { 0x340 + 0x10, 0x950 + 0x10 };
    for (int i = 0; i < 2; i++) {
        if (yh_pov_ok(pcm + known[i], loc, rot, fov)) { *outOff = known[i]; return 1; }
    }
    for (uint32_t o = 0x100; o < 0xA00; o += 8) {
        uint8_t b[0x40];
        if (!cg_read(pcm + o, b, sizeof(b))) continue;
        float x = yhf(b), y = yhf(b + 4), z = yhf(b + 8);
        float p = yhf(b + 0x18), ya = yhf(b + 0x1c), r = yhf(b + 0x20), f = yhf(b + 0x24);
        if (!(f > 20.f && f < 130.f)) continue;
        if (!(p > -89.9f && p < 89.9f)) continue;
        if (!(ya > -180.f && ya < 180.f)) continue;
        if (!(fabsf(r) < 1.f)) continue;
        if (!(fabsf(x) < 1e6f && fabsf(y) < 1e6f && fabsf(z) < 1e6f)) continue;
        if (x == 0.f && y == 0.f && z == 0.f) continue;
        *outOff = o;
        loc[0] = x; loc[1] = y; loc[2] = z;
        rot[0] = p; rot[1] = ya; rot[2] = r;
        *fov = f;
        return 1;
    }
    return 0;
}

int yh_probe_target(const char *name) {
    char b[320];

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

    uint64_t p = self;
    uint64_t target = 0;
    int n = 0;
    while (p && n < 800) {
        char cn[32] = {0};
        ds_kreadbuf(p + off_proc_p_name, cn, 32);
        if (cn[0] && strcasecmp(cn, name) == 0) { target = p; break; }
        p = ds_kread64(p + off_proc_p_list_le_next);
        n++;
    }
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

    // ---- 段表：从目标内存里现读，不靠猜 ----
    yh_seg segs[32];
    int nseg = yh_parse_macho(base, segs, 32);
    uint64_t dataLo = 0, dataHi = 0, bssLo = 0, bssHi = 0;
    g_img_lo = base;
    g_img_hi = base;
    if (nseg > 0) {
        for (int i = 0; i < nseg; i++) {
            uint64_t s = base + (segs[i].vmaddr - 0x100000000ULL);
            uint64_t e = s + segs[i].vmsize;
            if (strcmp(segs[i].name, "__TEXT") == 0) {
                g_img_lo = s;
                g_img_hi = e;
            } else if (strcmp(segs[i].name, "__DATA") == 0) {
                dataLo = s;
                dataHi = e;
                bssLo = s + segs[i].filesize;
                bssHi = e;
            }
        }
        snprintf(b, sizeof(b), "[段] %d 段 __TEXT=%#llx-%#llx __DATA=%#llx-%#llx bss=%#llx-%#llx\n",
                 nseg, (unsigned long long)g_img_lo, (unsigned long long)g_img_hi,
                 (unsigned long long)dataLo, (unsigned long long)dataHi,
                 (unsigned long long)bssLo, (unsigned long long)bssHi);
        log_write(b);
    } else {
        log_write("[段] 段表解析失败，退回保守范围\n");
        g_img_lo = base;
        g_img_hi = base + 0x899c000ULL;
        dataLo = g_img_hi;
        dataHi = dataLo + 0x17c0000ULL;
        bssLo = dataLo + 0x1338000ULL;
        bssHi = dataHi;
    }

    // ---- 1.23 SDK 的静态偏移，只作参考打印 ----
    {
        const struct { const char *name; uint64_t sdk; } ptrs[] = {
            { "World(旧)",        0x113e92db8ULL },
            { "UObjectArray(旧)", 0x109a7b4c0ULL },
            { "Engine(旧)",       0x109b171c8ULL },
            { "Names(旧)",        0x10f45c000ULL },
        };
        for (int i = 0; i < 4; i++) {
            uint64_t off = ptrs[i].sdk - 0x100000000ULL;
            uint64_t v = 0;
            if (cg_read(base + off, &v, 8)) {
                snprintf(b, sizeof(b), "[旧偏移] %s base+%#llx -> %#llx\n",
                         ptrs[i].name, (unsigned long long)off, (unsigned long long)v);
            } else {
                snprintf(b, sizeof(b), "[旧偏移] %s base+%#llx 读失败\n",
                         ptrs[i].name, (unsigned long long)off);
            }
            log_write(b);
        }
    }

    // ---- 扫 __DATA：先 bss 尾巴，不够再扫整个 __DATA ----
    g_pool_ok = 0;
    g_pool_blocks = 0;
    yh_scanres r;
    memset(&r, 0, sizeof(r));
    int pages = 0, fails = 0;

    g_RC_verbose = false;
    if (bssHi > bssLo) yh_scan_slots(bssLo, bssHi, &r, &pages, &fails);
    snprintf(b, sizeof(b), "[扫描] bss %d 页（失败 %d）world=%#llx(%d) pool=%d\n",
             pages, fails, (unsigned long long)r.world, r.worldScore, r.poolOk);
    log_write(b);

    if (r.worldScore < 10 || !r.poolOk) {
        if (dataHi > dataLo) yh_scan_slots(dataLo, dataHi, &r, &pages, &fails);
        snprintf(b, sizeof(b), "[扫描] 含 __DATA 共 %d 页（失败 %d）world=%#llx(%d) pool=%d\n",
                 pages, fails, (unsigned long long)r.world, r.worldScore, r.poolOk);
        log_write(b);
    }
    g_RC_verbose = true;

    if (r.poolOk) {
        char prev[192] = {0};
        yh_pool_head(r.pool, prev, sizeof(prev));
        g_pool_ok = 1;
        g_pool_blocks = r.poolSlot;
        snprintf(b, sizeof(b), "[名字池] blocks=%#llx 首项=%s\n",
                 (unsigned long long)r.poolSlot, prev);
        log_write(b);
    } else {
        log_write("[名字池] 没找到（类名解不出，链路照走）\n");
    }

    if (r.worldScore < 10) {
        // 名字池对上了，就按类名再挑一次：World 类的对象才是 UWorld
        for (int i = 0; i < r.nCand; i++) {
            uint64_t cls = 0;
            char cbuf[64] = {0}, obuf[64] = {0};
            const char *cn = "?";
            if (cg_read(r.cand[i] + 0x10, &cls, 8) && cls) {
                cn = yh_obj_name(cls, cbuf, sizeof(cbuf));
            }
            snprintf(b, sizeof(b), "[候选] %#llx 分 %d class=%s name=%s\n",
                     (unsigned long long)r.cand[i], r.candSc[i], cn,
                     yh_obj_name(r.cand[i], obuf, sizeof(obuf)));
            log_write(b);
            if (strstr(cn, "World") && r.worldScore < 10) {
                r.world = r.cand[i];
                r.worldSlot = 0;
                r.worldScore = 5;
            }
        }
    }

    if (r.worldScore < 10) {
        snprintf(b, sizeof(b), "[World] 没有合格候选（最高分 %d，命中 %d）\n",
                 r.worldScore, r.worldHits);
        log_write(b);
        log_write("[World] 请进一局训练后再点一次\n");
        return 0;
    }

    uint64_t world = r.world;
    char nb[128] = {0};
    snprintf(b, sizeof(b), "[World] %#llx（槽 %#llx 分 %d）class=%s\n",
             (unsigned long long)world, (unsigned long long)r.worldSlot, r.worldScore,
             yh_obj_name(world, nb, sizeof(nb)));
    log_write(b);

    // ---- World -> PersistentLevel ----
    uint32_t lvlOff = 0;
    uint64_t level = 0;
    if (!yh_find_level(world, &lvlOff, &level)) {
        log_write("[世界] level 没找到\n");
        return 0;
    }
    snprintf(b, sizeof(b), "[世界] World+%#x = PersistentLevel %#llx class=%s\n",
             lvlOff, (unsigned long long)level, yh_obj_name(level, nb, sizeof(nb)));
    log_write(b);

    // ---- level -> Actors ----
    uint32_t actOff = 0, actCnt = 0;
    uint64_t actPtr = 0;
    if (!yh_find_actors(level, &actOff, &actPtr, &actCnt)) {
        log_write("[世界] Actors 数组没找到\n");
        return 0;
    }
    snprintf(b, sizeof(b), "[世界] Actors level+%#x ptr=%#llx count=%u\n",
             actOff, (unsigned long long)actPtr, actCnt);
    log_write(b);

    // ---- 遍历：+0xB0 有相机指针的只有本地玩家 ----
    uint32_t limit = actCnt;
    if (limit > 1024) limit = 1024;
    uint64_t *actors = calloc(limit, sizeof(uint64_t));
    if (!actors) return 0;
    if (!cg_read(actPtr, actors, (uint64_t)limit * 8)) {
        log_write("[世界] 读 Actors 数组失败\n");
        free(actors);
        return 0;
    }

    uint64_t local = 0, pcm = 0;
    uint64_t candA[4] = {0}, candM[4] = {0};
    int nCandA = 0;
    for (uint32_t i = 0; i < limit; i++) {
        uint64_t q = 0;
        if (!actors[i]) continue;
        if (!cg_read(actors[i] + 0xB0, &q, 8) || !yh_is_heap(q)) continue;
        if (nCandA < 4) { candA[nCandA] = actors[i]; candM[nCandA] = q; nCandA++; }
        uint32_t poff = 0;
        float loc[3], rot[3], fov = 0;
        if (!yh_find_pov(q, &poff, loc, rot, &fov)) continue;
        local = actors[i];
        pcm = q;
        g_pov_off = poff;
        snprintf(b, sizeof(b), "[本地] actor=%#llx（第 %u 个）class=%s cameraMgr=%#llx pov+%#x\n",
                 (unsigned long long)local, i, yh_obj_name(local, nb, sizeof(nb)),
                 (unsigned long long)pcm, poff);
        log_write(b);
        break;
    }

    // 没找到本地玩家：把 +0xB0 有值的角色和它后面的字节打出来，下一版按这个改
    if (!local && nCandA) {
        for (int k = 0; k < nCandA; k++) {
            snprintf(b, sizeof(b), "[候选角色] %#llx class=%s cameraMgr=%#llx\n",
                     (unsigned long long)candA[k], yh_obj_name(candA[k], nb, sizeof(nb)),
                     (unsigned long long)candM[k]);
            log_write(b);
        }
        uint8_t d[0x80];
        if (cg_read(candM[0] + 0x330, d, sizeof(d))) {
            for (int k = 0; k < 8; k++) {
                const uint8_t *q = d + k * 16;
                snprintf(b, sizeof(b), "[相机转储] +%#x: %016llx %016llx | %.2f %.2f %.2f %.2f\n",
                         0x330 + k * 16, (unsigned long long)yle64(q), (unsigned long long)yle64(q + 8),
                         yhf(q), yhf(q + 4), yhf(q + 8), yhf(q + 12));
                log_write(b);
            }
        }
    }

    // ---- 类名直方图 ----
    uint32_t scanN = limit < 400 ? limit : 400;
    yh_clsrec recs[24];
    int nrec = 0, named = 0;
    for (uint32_t i = 0; i < scanN; i++) {
        char cn[48] = {0};
        const char *s;
        if (!actors[i]) continue;
        s = yh_obj_name(actors[i], cn, sizeof(cn));
        if (!s || strcmp(s, "?") == 0) continue;
        named++;
        int k = 0;
        for (; k < nrec; k++) {
            if (strcmp(recs[k].name, s) == 0) { recs[k].cnt++; break; }
        }
        if (k == nrec && nrec < 24) {
            snprintf(recs[nrec].name, sizeof(recs[nrec].name), "%s", s);
            recs[nrec].cnt = 1;
            nrec++;
        }
    }
    if (named) {
        for (int i = 0; i < nrec; i++) {
            for (int j = i + 1; j < nrec; j++) {
                if (recs[j].cnt > recs[i].cnt) {
                    yh_clsrec t = recs[i];
                    recs[i] = recs[j];
                    recs[j] = t;
                }
            }
        }
        snprintf(b, sizeof(b), "[类名] %d/%u 个 actor 解出名字，前 %d 类：\n",
                 named, scanN, nrec > 8 ? 8 : nrec);
        log_write(b);
        for (int i = 0; i < nrec && i < 8; i++) {
            snprintf(b, sizeof(b), "   %-30s x%d\n", recs[i].name, recs[i].cnt);
            log_write(b);
        }
    } else {
        snprintf(b, sizeof(b), "[类名] %u 个 actor 都没解出名字\n", scanN);
        log_write(b);
    }

    // ---- 相机 POV ----
    if (local && pcm) {
        float loc[3], rot[3], fov = 0;
        uint64_t pov = pcm + g_pov_off;
        if (yh_pov_ok(pov, loc, rot, &fov)) {
            snprintf(b, sizeof(b), "[相机] POV=%#llx(+%#x) loc=(%.1f, %.1f, %.1f) rot=(%.2f, %.2f, %.2f) fov=%.1f\n",
                     (unsigned long long)pov, g_pov_off, loc[0], loc[1], loc[2], rot[0], rot[1], rot[2], fov);
            log_write(b);
        } else {
            log_write("[相机] POV 值不合规（偏移变了）\n");
        }
        uint8_t dump[0x60];
        if (cg_read(pcm + (g_pov_off - 0x10), dump, sizeof(dump))) {
            snprintf(b, sizeof(b), "[相机] Cache+0x00: %016llx %016llx %016llx %016llx\n",
                     (unsigned long long)yle64(dump), (unsigned long long)yle64(dump + 8),
                     (unsigned long long)yle64(dump + 16), (unsigned long long)yle64(dump + 24));
            log_write(b);
        }
        if (cg_read(local + 0x1C0, dump, sizeof(dump))) {
            snprintf(b, sizeof(b), "[角色] +0x1C0: %016llx %016llx %016llx %016llx\n",
                     (unsigned long long)yle64(dump), (unsigned long long)yle64(dump + 8),
                     (unsigned long long)yle64(dump + 16), (unsigned long long)yle64(dump + 24));
            log_write(b);
        }
    } else {
        log_write("[本地] 没找到带相机的角色（人还没进局？）\n");
    }

    free(actors);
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
