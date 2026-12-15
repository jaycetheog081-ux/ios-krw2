//
//  rcgame.m — 目标进程内存映射读
//
//  只用内核拿到的 vm_map，不需要 task port、不需要 ptrace：
//    - vm_map_iterate_entries 定位主二进制（首个 >= 8MB 的段就是 __TEXT）
//    - remote_read -> vm_map_remote_page 把目标页映射进本进程读
//    - 连续失败 4 次即停用，避免把一个不可用的通道反复重试拖死 App
//
//  App Store 包的 __TEXT 是加密的（cryptid=1），读头可能失败；
//  所以 base 只用区段边界推，不靠读 magic 校验。
//
#import <Foundation/Foundation.h>
#import <mach/mach.h>
#import <string.h>
#import "rcgame.h"
#import "../TaskRop/RemoteCall.h"
#import "../kexploit/kutils.h"
#import "../kexploit/krw.h"
#import "../kexploit/offsets.h"

extern uint64_t g_RC_vmMap;
extern void vm_map_iterate_entries(uint64_t vm_map,
                                   void (^block)(uint64_t start, uint64_t end, uint64_t entry, BOOL *stop));

#define PREFERRED_BASE 0x100000000ULL
#define MH_MAGIC_64_U  0xfeedfacfU

static uint64_t g_base  = 0;
static uint64_t g_slide = 0;
static bool     g_open  = false;
static bool     g_dead  = false;
static int      g_fail  = 0;
static bool     g_soft  = false;   // 扫描模式：坏地址只当这一次失败，不关整条通道

void cg_set_soft_scan(void) {
    g_soft = true;
    g_dead = false;
    g_fail = 0;
}

void cg_close(void);

int32_t  cg_pid(void)        { return 0; }
uint64_t cg_unity_base(void) { return g_base; }
uint64_t cg_find_unity(void) { return g_slide; }

// 进程名包含 filter 的进程（filter 传 NULL 列全部，最多 400 条）
void cg_list_processes(const char *filter) {
    uint64_t p = proc_self();
    int n = 0;
    while (p && n < 400) {
        char name[64] = {0};
        kreadbuf(p + off_proc_p_name, name, sizeof(name) - 1);
        int32_t pid = kread32(p + off_proc_p_pid);
        if (name[0] && (!filter || strstr(name, filter))) {
            printf("[ps] %5d  %s\n", pid, name);
            n++;
        }
        p = kread64(p + off_proc_p_list_le_next);
    }
    if (n == 0) printf("[ps] 没有匹配 %s 的进程\n", filter ? filter : "*");
}

bool cg_open(const char *process_name) {
    uint64_t proc = proc_find_by_name(process_name);
    if (!proc || proc == (uint64_t)-1) {
        printf("[cg] 找不到进程 %s\n", process_name);
        return false;
    }
    return cg_open_proc(proc);
}

bool cg_open_proc(uint64_t proc) {
    if (g_open) cg_close();
    if (!proc || proc == (uint64_t)-1) return false;
    const char *process_name = "target";
    uint64_t map = task_get_vm_map(proc_task(proc));
    if (!map) {
        printf("[cg] task_get_vm_map 失败\n");
        return false;
    }
    g_RC_vmMap = map;
    printf("[cg] %s proc=0x%llx vmMap=0x%llx\n", process_name,
           (unsigned long long)proc, (unsigned long long)map);

    // 首个 >= 8MB 的段即主二进制 __TEXT（__PAGEZERO 与 dylib 都比它小）
    // 再用 Mach-O 头复核：magic + filetype=MH_EXECUTE + 首段是 __TEXT 且 vmaddr 就是本段起点
    __block uint64_t first = 0;
    uint64_t *cand = calloc(8, sizeof(uint64_t));   // 块里不能捕获数组，用指针
    __block int ncand = 0;
    __block int seen = 0;
    vm_map_iterate_entries(map, ^(uint64_t s, uint64_t e, uint64_t entry, BOOL *stop) {
        seen++;
        if (seen <= 6) printf("[区段] 0x%llx - 0x%llx\n",
                              (unsigned long long)s, (unsigned long long)e);
        if (e > s && e - s >= 0x800000ULL && s >= PREFERRED_BASE && ncand < 8) {
            cand[ncand++] = s;
        }
        if (seen > 400 || ncand >= 8) *stop = YES;
    });

    for (int i = 0; i < ncand && !first; i++) {
        uint8_t hdr[32];
        if (!cg_peek(cand[i], hdr, sizeof(hdr))) continue;
        uint32_t magic = 0, ft = 0, ncmds = 0, szcmds = 0;
        memcpy(&magic, hdr, 4);
        memcpy(&ft, hdr + 12, 4);
        memcpy(&ncmds, hdr + 16, 4);
        memcpy(&szcmds, hdr + 20, 4);
        if (magic != MH_MAGIC_64_U || ft != 2 || ncmds == 0 || szcmds < 8) continue;
        uint8_t lc[80];
        if (!cg_peek(cand[i] + 32, lc, sizeof(lc))) continue;
        uint32_t cmd = 0, lcsz = 0;
        memcpy(&cmd, lc, 4);
        memcpy(&lcsz, lc + 4, 4);
        if (cmd != 0x19 || lcsz < 72) continue;
        char segname[17] = {0};
        memcpy(segname, lc + 8, 16);
        uint64_t vmaddr = 0;
        memcpy(&vmaddr, lc + 24, 8);
        if (strcmp(segname, "__TEXT") != 0) continue;
        if (vmaddr != PREFERRED_BASE) continue;   // 文件内的首选基址必须是 0x100000000
        first = cand[i];
    }
    g_fail = 0;
    g_dead = false;
    if (!first && ncand > 0) {
        // 头部读不到（加密/未驻留）时退回第一个候选，不能整条链就这么断掉
        first = cand[0];
        printf("[cg] 头部复核没通过，退回第一个候选 0x%llx\n", (unsigned long long)first);
    }
    if (!first) {
        printf("[cg] 没找到主二进制段（扫了 %d 段）\n", seen);
        free(cand);
        return false;
    }

    g_base  = first;
    g_slide = first - PREFERRED_BASE;
    printf("[cg] base=0x%llx slide=0x%llx（第 %d 段）\n",
           (unsigned long long)g_base, (unsigned long long)g_slide, seen);
    g_open  = true;
    g_dead  = false;
    g_fail  = 0;
    free(cand);
    return true;
}

bool cg_peek(uint64_t addr, void *out, uint64_t len) {
    if (!g_RC_vmMap || !addr || !out || !len) return false;
    if (g_dead) return false;
    if (remote_read(addr, out, len)) {
        g_fail = 0;
        return true;
    }
    // 扫描模式：单次失败就返回 false，不累计、不停用
    if (g_soft) return false;
    if (++g_fail >= 4) {
        g_dead = true;
        printf("[cg] 连续 4 次映射失败，本次运行停用读\n");
    }
    return false;
}

bool cg_read(uint64_t addr, void *out, uint64_t len) { return cg_peek(addr, out, len); }

bool cg_read8(uint64_t addr, uint64_t *out) { return cg_peek(addr, out, 8); }

void cg_close(void) {
    rc_cache_release_all();
    g_RC_vmMap = 0;
    g_open = false;
    g_dead = false;
    g_fail = 0;
    g_soft = false;
    g_base = g_slide = 0;
}
