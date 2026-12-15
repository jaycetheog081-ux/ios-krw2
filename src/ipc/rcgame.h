//
//  rcgame.h — 目标进程内存映射读（只要 vm_map，不需要 task port）
//
#ifndef rcgame_h
#define rcgame_h

#include <stdint.h>
#include <stdbool.h>

// 连上目标：内核取 vm_map，定位主二进制段
bool     cg_open(const char *process_name);
bool     cg_open_proc(uint64_t proc);

// 主二进制 base / slide（SDK 里 "0x100000000 + off" 的加数）
int32_t  cg_pid(void);
uint64_t cg_unity_base(void);
uint64_t cg_find_unity(void);

// 页映射读：失败不会崩，连续失败 4 次后本次运行停用
bool     cg_read(uint64_t addr, void *out, uint64_t len);
bool     cg_peek(uint64_t addr, void *out, uint64_t len);
bool     cg_read8(uint64_t addr, uint64_t *out);

// 扫描模式：单个地址读失败只当作失败，不累计停用整条读通道
void     cg_set_soft_scan(void);

// 列进程（内核 proc 链）
void     cg_list_processes(const char *filter);

// 断开并清页缓存
void     cg_close(void);

// 读统计（对齐 YH 的 _mem_read 计数，排查用）
void     rc_read_stats(uint64_t *pages, uint64_t *fails);
void     rc_read_stats_reset(void);

#endif /* rcgame_h */
