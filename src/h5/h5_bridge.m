//
//  h5_bridge.m — 把 H5GG 的 MemScan 内存操作接到我们的内核跨进程读/写上
//

#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#import "../kexploit/kutils.h"
#import "../kexploit/krw.h"
#import "../kexploit/offsets.h"
#import "../ipc/rcgame.h"

extern uint64_t g_RC_vmMap;
extern void vm_map_iterate_entries(uint64_t vm_map,
                                   void (^block)(uint64_t start, uint64_t end, uint64_t entry, BOOL *stop));
extern bool remote_write(uint64_t dst, const void *src, uint64_t size);

int h5gg_set_target_pid(int pid);
void h5gg_show_menu(void);

bool h5kr_read(uint64_t addr, void *buf, size_t len)
{
    if (!buf || !len) return false;
    return cg_read(addr, buf, len);
}

bool h5kr_write(uint64_t addr, const void *buf, size_t len)
{
    if (!buf || !len) return false;
    return remote_write(addr, buf, len);
}

int h5kr_regions(uint64_t *bases, uint64_t *sizes, int maxn)
{
    if (!g_RC_vmMap) return 0;
    __block int n = 0;
    vm_map_iterate_entries(g_RC_vmMap, ^(uint64_t start, uint64_t end, uint64_t entry, BOOL *stop) {
        if (n >= maxn) { *stop = YES; return; }
        if (end <= start) return;
        bases[n] = start;
        sizes[n] = end - start;
        n++;
    });
    return n;
}

bool h5kr_set_target_pid(int pid)
{
    uint64_t proc = proc_find((pid_t)pid);
    if (!proc || proc == (uint64_t)-1) return false;
    return cg_open_proc(proc);
}

extern void log_write(const char *msg);
extern int proc_pidpath(int pid, void *buffer, uint32_t buffersize);

// 自动列出“正在运行的 App 进程”（内核 proc 链 + 路径过滤 /Application/）
int h5_list_apps(void)
{
    uint64_t self = proc_self();
    uint64_t p = self;
    int n = 0;
    char lb[160];
    while (p && n < 400) {
        char name[64] = {0};
        kreadbuf(p + off_proc_p_name, name, sizeof(name) - 1);
        int32_t pid = kread32(p + off_proc_p_pid);
        char path[1024] = {0};
        if (pid > 0 && proc_pidpath(pid, path, sizeof(path)) > 0 && strstr(path, "/Application/")) {
            snprintf(lb, sizeof(lb), "[进程] %d  %s\n", pid, name);
            log_write(lb);
            n++;
        }
        p = kread64(p + off_proc_p_list_le_next);
        if (p == self) break;
    }
    snprintf(lb, sizeof(lb), "[进程] 共 %d 个\n", n);
    log_write(lb);
    return n;
}

// 输入 pid → 把 H5GG 的目标设成该进程
int h5_select_pid(int pid)
{
    return h5gg_set_target_pid(pid) ? 1 : 0;
}

// 由 ViewController 在内核 ready 后调用（主线程）：打开 H5GG 面板并把目标设成 CodeV
void h5_attach_and_show(void)
{
    h5gg_show_menu();   // 创建 h5gg 引擎 + 显示 H5GG 悬浮面板

    uint64_t p = proc_find_by_name("CodeV");
    if (p && p != (uint64_t)-1) {
        int32_t pid = kread32(p + off_proc_p_pid);
        if (h5gg_set_target_pid((int)pid)) {
            char lb[96];
            snprintf(lb, sizeof(lb), "[目标] CodeV  pid=%d\n", pid);
            log_write(lb);
        }
    }
}
