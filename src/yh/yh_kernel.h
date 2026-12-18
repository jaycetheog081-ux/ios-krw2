//
//  yh_kernel.h
//  ios-krw2 / 对照 YH 结构
//
//  命名、顺序、日志全部对齐 YH (14).ipa 的实现：
//    dlkerncache -> offsets_init -> ds_run -> ds_is_ready -> ds_kread64
//

#ifndef yh_kernel_h
#define yh_kernel_h

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---------- 与 YH 主程序一致的导出 ----------

int      dlkerncache(const char *path);          // 0 成功；内置表命中直接返回 0
const char *lastkernerror(void);                 // 上次错误串
void     setkernerror(const char *fmt, ...);
void     offsets_init(void);                     // darksword 静态表（XPF 结果另行应用）
int      xpf_offsets_init(void);                 // 用 XPF 结果覆盖 off_*
int      install_builtin_kernel_symbol_offsets(void); // 内置表匹配，返回 1 命中

int      ds_run(void);                           // 执行内核利用
int      ds_is_ready(void);
uint64_t ds_get_kernel_base(void);
uint64_t ds_get_kernel_slide(void);
uint64_t ds_get_rw_socket_pcb(void);

uint64_t ds_kread64(uint64_t addr);
uint32_t ds_kread32(uint64_t addr);
void     ds_kread(uint64_t addr, void *buf, uint64_t len);
void     ds_kreadbuf(uint64_t addr, void *buf, uint64_t len);
uint64_t ds_kreadptr(uint64_t addr);
int      ds_kwrite32(uint64_t addr, uint32_t val);
int      ds_kwritezoneelement(uint64_t dst, const void *src, uint64_t len);
int      ds_isvalid(uint64_t addr);

typedef void (*ds_progress_cb)(const char *msg);
void     ds_set_progress_callback(ds_progress_cb cb);
void     ds_set_log_callback(ds_progress_cb cb);

int yh_probe_target(const char *name);
int yh_pak_apply(int useEsp);   // 1=内透  0=原厂
int yh_scan_key(void);           // 扫 CodeV 内存找 pak AES key
int yh_auto_scan(void);
int yh_esp_probe(void);
int yh_esp_start(void);
int yh_esp_frame(float *out, int maxBoxes);          // v2 自动定位 FUObjectArray（结构自校验）

// ---------- kernelcache ----------

/// 下载并抽出 kernelcache。成功返回路径。
/// device 例 "iPhone16,2"，build 例 "21G93"。
char *grab_kernelcache(const char *device, const char *build, const char *destDir);

#ifdef __cplusplus
}
#endif

#endif /* yh_kernel_h */
