//
//  LogTextView.m
//  darksword-kexploit-fun
//
//  Created by seo on 4/7/26.
//

#import "LogTextView.h"
#include <pthread.h>
#include <string.h>

#define LOG_MAX_LINES   50000
#define LOG_TRIM_TO     30000
#define LOG_LINE_SIZE   2560

static char            log_buf[LOG_MAX_LINES][LOG_LINE_SIZE];
static int             log_count = 0;
static int             log_dirty = 0;
static pthread_mutex_t log_mutex = PTHREAD_MUTEX_INITIALIZER;
static FILE           *g_log_fp = NULL;
static char            g_log_path[1024] = {0};

static void log_append_line_locked(const char *line) {
    if (log_count >= LOG_MAX_LINES) {
        memmove(log_buf[0], log_buf[LOG_MAX_LINES - LOG_TRIM_TO], LOG_TRIM_TO * LOG_LINE_SIZE);
        log_count = LOG_TRIM_TO;
    }
    strlcpy(log_buf[log_count], line, LOG_LINE_SIZE);
    log_count++;
    log_dirty = 1;
}

void log_init(void) {
    pthread_mutex_lock(&log_mutex);
    log_count = 0;
    log_dirty = 0;
    if (!g_log_fp) {
        NSString *doc = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        if (!doc.length) doc = NSTemporaryDirectory();
        NSString *p = [doc stringByAppendingPathComponent:@"probe.log"];
        strlcpy(g_log_path, p.fileSystemRepresentation, sizeof(g_log_path));
        g_log_fp = fopen(g_log_path, "a");
    }
    pthread_mutex_unlock(&log_mutex);
}

// 上次会话写到崩溃点的日志读回界面（最多 maxLines 行）
void log_load_tail(int maxLines) {
    pthread_mutex_lock(&log_mutex);
    if (g_log_path[0]) {
        FILE *f = fopen(g_log_path, "r");
        if (f) {
            fseek(f, 0, SEEK_END);
            long sz = ftell(f);
            long start = sz > 131072 ? sz - 131072 : 0;
            fseek(f, start, SEEK_SET);
            long n = sz - start;
            char *buf = (char *)malloc((size_t)n + 1);
            if (buf) {
                size_t rd = fread(buf, 1, (size_t)n, f);
                buf[rd] = '\0';
                // 从尾部往前数 maxLines 个换行
                int lines = 0;
                long i = (long)rd - 1;
                for (; i >= 0; i--) {
                    if (buf[i] == '\n') {
                        lines++;
                        if (lines >= maxLines) { i++; break; }
                    }
                }
                if (i < 0) i = 0;
                char *p = buf + i;
                while (*p) {
                    char *nl = strchr(p, '\n');
                    if (nl) *nl = '\0';
                    if (p[0]) log_append_line_locked(p);
                    if (!nl) break;
                    p = nl + 1;
                }
                free(buf);
            }
            fclose(f);
        }
    }
    pthread_mutex_unlock(&log_mutex);
}

static char line_buf[LOG_LINE_SIZE];
static int  line_pos = 0;
int g_log_quiet = 0;

static int log_is_noisy(const char *m) {
    return !strncmp(m, "[+]", 3) || !strncmp(m, "[i]", 3) || !strncmp(m, "[*]", 3) ||
           !strncmp(m, "[leak]", 6) || !strncmp(m, "[kex]", 5) || !strncmp(m, "[ds]", 4) ||
           !strncmp(m, "KRW ready", 9) || !strncmp(m, "early_kread64", 13) || !strncmp(m, "win??", 5) ||
           !strncmp(m, "[builtin]", 9) || !strncmp(m, "(builtin)", 9) || !strncmp(m, "builtin offsets", 15) ||
           !strncmp(m, "[vm_create_shmem", 16) || !strncmp(m, "[vm_map_remote_page", 19) ||
           !strncmp(m, "[remote_read", 12) || !strncmp(m, "[remote_write", 13) ||
           !strncmp(m, "[cg]", 4);
}

void log_write(const char *msg) {
    if (g_log_quiet && log_is_noisy(msg)) return;
    pthread_mutex_lock(&log_mutex);
    
    while (*msg) {
        if (*msg == '\n') {
            line_buf[line_pos] = '\0';
            log_append_line_locked(line_buf);
            if (g_log_fp) {
                fwrite(line_buf, 1, (size_t)line_pos, g_log_fp);
                fputc('\n', g_log_fp);
                fflush(g_log_fp);
            }
            line_pos = 0;
        } else {
            if (line_pos < LOG_LINE_SIZE - 1) {
                line_buf[line_pos++] = *msg;
            }
        }
        msg++;
    }
    
    pthread_mutex_unlock(&log_mutex);
}

static NSString *log_snapshot(void) {
    pthread_mutex_lock(&log_mutex);
    if (!log_dirty) {
        pthread_mutex_unlock(&log_mutex);
        return nil;
    }
    log_dirty = 0;
    NSMutableString *s = [[NSMutableString alloc] initWithCapacity:log_count * 80];
    for (int i = 0; i < log_count; i++) {
        NSString *line = [NSString stringWithUTF8String:log_buf[i]];
        if (!line) line = [[NSString alloc] initWithBytes:log_buf[i] length:strlen(log_buf[i]) encoding:NSISOLatin1StringEncoding];
        if (line) [s appendFormat:@"%@\n", line];
    }
    pthread_mutex_unlock(&log_mutex);
    return s;
}

@interface LogTextView ()
@property (nonatomic, strong) CADisplayLink *displayLink;
@end

@implementation LogTextView

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) [self setup];
    return self;
}

- (instancetype)initWithCoder:(NSCoder *)coder {
    self = [super initWithCoder:coder];
    if (self) [self setup];
    return self;
}

- (void)setup {
    self.editable = NO;
    self.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    self.backgroundColor = UIColor.blackColor;
    self.textColor = UIColor.greenColor;
    
    _displayLink = [CADisplayLink displayLinkWithTarget:self selector:@selector(tick)];
    _displayLink.preferredFramesPerSecond = 60;
    [_displayLink addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
}

- (void)tick {
    NSString *snap = log_snapshot();
    if (!snap) return;
    self.text = snap;
    [self scrollRangeToVisible:NSMakeRange(snap.length, 0)];
}

- (void)removeFromSuperview {
    [_displayLink invalidate];
    _displayLink = nil;
    [super removeFromSuperview];
}

@end
