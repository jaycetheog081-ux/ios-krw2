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
extern void log_write(const char *msg);
extern int patch_sandbox_ext(void);
extern int check_sandbox_var_rw(void);

int h5gg_set_target_pid(int pid);
void h5gg_show_menu(void);

static NSArray *g_h5apps = nil;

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
    char lb[128];
    uint64_t proc = proc_find((pid_t)pid);
    if (!proc || proc == (uint64_t)-1) {
        snprintf(lb, sizeof(lb), "[选进程] proc_find 没找到 pid=%d\n", pid);
        log_write(lb);
        return false;
    }
    if (!cg_open_proc(proc)) {
        snprintf(lb, sizeof(lb), "[选进程] cg_open_proc 失败 pid=%d\n", pid);
        log_write(lb);
        return false;
    }
    cg_set_soft_scan();   // 读页失败别停用整条通道（H5GG 会读很多无效页）
    return true;
}

// 供界面用的进程列表（元素：@{@"pid": @(int), @"name": NSString}）
NSArray *h5_apps(void) { return g_h5apps; }

// 自动列出“正在运行的 App”（任务栏里还活着的那些）
// 做法：从 /var/containers/Bundle/Application 列出已装 app 的可执行名 → 和内核 proc 链的 p_name 对
int h5_list_apps(void)
{
    if (check_sandbox_var_rw() != 0) patch_sandbox_ext();

    NSMutableDictionary *nameMap = [NSMutableDictionary dictionary];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *dirs = [fm contentsOfDirectoryAtPath:@"/var/containers/Bundle/Application" error:nil];
    for (NSString *d in dirs) {
        NSString *appdir = [NSString stringWithFormat:@"/var/containers/Bundle/Application/%@", d];
        NSArray *items = [fm contentsOfDirectoryAtPath:appdir error:nil];
        for (NSString *it in items) {
            if (![it hasSuffix:@".app"]) continue;
            NSString *plistPath = [NSString stringWithFormat:@"%@/%@/Info.plist", appdir, it];
            NSDictionary *pl = [NSDictionary dictionaryWithContentsOfFile:plistPath];
            NSString *exe = pl[@"CFBundleExecutable"];
            NSString *disp = pl[@"CFBundleDisplayName"] ?: pl[@"CFBundleName"] ?: [it stringByDeletingPathExtension];
            NSString *appname = [it stringByDeletingPathExtension];
            if (disp) {
                if (exe.length) nameMap[exe.lowercaseString] = disp;
                nameMap[appname.lowercaseString] = disp;
                nameMap[disp.lowercaseString] = disp;
            }
        }
    }

    NSMutableArray *arr = [NSMutableArray array];
    int n = 0;
    char lb[220];
    uint64_t self = proc_self();
    uint64_t p = self;
    while (p && n < 400) {
        char name[64] = {0};
        kreadbuf(p + off_proc_p_name, name, sizeof(name) - 1);
        int32_t pid = kread32(p + off_proc_p_pid);
        if (pid > 0 && name[0]) {
            NSString *key = [[NSString stringWithUTF8String:name] lowercaseString];
            NSString *disp = nameMap[key];
            if (!disp) {
                // 名字被截断 / 大小写不一致：前缀匹配兜底
                for (NSString *k in nameMap) {
                    if (k.length >= 5 && (k.length != key.length) &&
                        ([k hasPrefix:key] || [key hasPrefix:k])) { disp = nameMap[k]; break; }
                }
            }
            if (disp) {
                snprintf(lb, sizeof(lb), "[进程] %d  %s\n", pid, disp.UTF8String);
                log_write(lb);
                [arr addObject:@{@"pid": @(pid), @"name": disp}];
                n++;
            }
        }
        p = kread64(p + off_proc_p_list_le_next);
        if (p == self) break;
    }
    g_h5apps = [arr copy];
    snprintf(lb, sizeof(lb), "[进程] 共 %d 个\n", n);
    log_write(lb);
    return n;
}

// 输入 pid → 把 H5GG 的目标设成该进程
int h5_select_pid(int pid)
{
    return h5gg_set_target_pid(pid) ? 1 : 0;
}

uint64_t h5_target_base(void) { return cg_unity_base(); }

// 由 ViewController 在内核 ready 后调用（主线程）：打开 H5GG 面板
void h5_attach_and_show(void)
{
    h5gg_show_menu();   // 创建 h5gg 引擎 + 显示 H5GG 悬浮面板
}
