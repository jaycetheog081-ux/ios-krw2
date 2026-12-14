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
    __block uint64_t first = 0;
    __block int seen = 0;
    vm_map_iterate_entries(map, ^(uint64_t s, uint64_t e, uint64_t entry, BOOL *stop) {
        seen++;
        if (seen <= 6) printf("[区段] 0x%llx - 0x%llx\n",
                              (unsigned long long)s, (unsigned long long)e);
        if (e > s && e - s >= 0x800000ULL && s >= PREFERRED_BASE) {
            first = s;
            *stop = YES;
        }
    });
    if (!first) {
        printf("[cg] 没找到主二进制段（扫了 %d 段）\n", seen);
        return false;
    }

    g_base  = first;
    g_slide = first - PREFERRED_BASE;
    printf("[cg] base=0x%llx slide=0x%llx（第 %d 段）\n",
           (unsigned long long)g_base, (unsigned long long)g_slide, seen);
    g_open  = true;
    g_dead  = false;
    g_fail  = 0;
    return true;
}

bool cg_peek(uint64_t addr, void *out, uint64_t len) {
    if (!g_RC_vmMap || !addr || !out || !len) return false;
    if (g_dead) return false;
    if (remote_read(addr, out, len)) {
        g_fail = 0;
        return true;
    }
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
    g_base = g_slide = 0;
}
