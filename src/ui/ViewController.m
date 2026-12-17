#import "ViewController.h"
#import "LogTextView.h"
#import "yh_kernel.h"

void h5_attach_and_show(void);
int  h5_list_apps(void);
int  h5_select_pid(int pid);

@interface ViewController ()
@property (nonatomic, strong) LogTextView *log;
@property (nonatomic, strong) UILabel *hintLabel;
@property (nonatomic, strong) UITextField *pidField;
@property (nonatomic, strong) UIButton *okBtn;
@property (nonatomic, assign) BOOL running;
@end

@implementation ViewController

extern int g_log_quiet;

static void out_line(const char *s) {
    char t[1200];
    snprintf(t, sizeof(t), "%s\n", s);
    log_write(t);
}

- (void)viewDidLoad {
    [super viewDidLoad];
    // 和 H5GG 面板一样的浅灰底
    self.view.backgroundColor = [UIColor colorWithRed:0.906 green:0.906 blue:0.906 alpha:1.0];

    log_init();
    log_load_tail(70);
    log_write("\n---- 新会话 ----\n");

    self.log = [[LogTextView alloc] init];
    self.log.backgroundColor = [UIColor colorWithRed:0.906 green:0.906 blue:0.906 alpha:1.0];
    self.log.textColor = [UIColor colorWithWhite:0.06 alpha:1];
    self.log.textContainerInset = UIEdgeInsetsMake(10, 8, 10, 8);
    [self.view addSubview:self.log];

    self.hintLabel = [[UILabel alloc] init];
    self.hintLabel.text = @"选择进程pid：";
    self.hintLabel.font = [UIFont systemFontOfSize:17 weight:UIFontWeightMedium];
    self.hintLabel.textColor = [UIColor colorWithWhite:0.08 alpha:1];
    [self.view addSubview:self.hintLabel];

    self.pidField = [[UITextField alloc] init];
    self.pidField.keyboardType = UIKeyboardTypeNumberPad;
    self.pidField.borderStyle = UITextBorderStyleRoundedRect;
    self.pidField.backgroundColor = UIColor.whiteColor;
    self.pidField.placeholder = @"pid";
    self.pidField.font = [UIFont systemFontOfSize:17];
    [self.view addSubview:self.pidField];

    self.okBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.okBtn setTitle:@"确认" forState:UIControlStateNormal];
    [self.okBtn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    self.okBtn.titleLabel.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
    self.okBtn.backgroundColor = [UIColor colorWithRed:0.18 green:0.62 blue:0.36 alpha:1.0];
    self.okBtn.layer.cornerRadius = 8;
    [self.okBtn addTarget:self action:@selector(onConfirmPid) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.okBtn];

    // 点空白处收起键盘
    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(dismissKb)];
    tap.cancelsTouchesInView = NO;
    [self.view addGestureRecognizer:tap];

    ds_set_progress_callback(out_line);
    ds_set_log_callback(out_line);

    // 打开 App 自动初始化内核
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [self run];
    });
}

- (void)dismissKb {
    [self.view endEditing:YES];
}

- (void)onConfirmPid {
    NSString *s = [self.pidField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    int pid = s.length ? [s intValue] : 0;
    if (pid <= 0) {
        out_line("pid 无效");
        return;
    }
    int ok = ds_is_ready() ? h5_select_pid(pid) : 0;
    if (ok) {
        char b[96];
        snprintf(b, sizeof(b), "目标进程已选：pid=%d", pid);
        out_line(b);
    } else {
        out_line("选进程失败，pid 对不对？");
    }
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGFloat w = self.view.bounds.size.width, h = self.view.bounds.size.height;
    CGFloat margin = 12;
    CGFloat bottom = 78;
    self.log.frame = CGRectMake(margin, 58, w - margin * 2, h - 58 - bottom - 6);

    CGFloat y = h - bottom;
    self.hintLabel.frame = CGRectMake(margin, y + 8, 112, 32);
    CGFloat fieldX = margin + 114;
    self.okBtn.frame = CGRectMake(w - margin - 62, y + 6, 62, 36);
    self.pidField.frame = CGRectMake(fieldX, y + 6, self.okBtn.frame.origin.x - fieldX - 8, 36);
}

- (void)run {
    if (self.running || ds_is_ready()) return;
    self.running = YES;
    out_line("内核加载中…");

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        g_log_quiet = 1;   // 过滤内核层的啰嗦日志

        NSString *doc = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        NSString *kc = [doc stringByAppendingPathComponent:@"kernelcache"];

        int rc = dlkerncache(kc.fileSystemRepresentation);
        char buf[256];
        if (rc != 0) {
            snprintf(buf, sizeof(buf), "内核缓存失败: %s", lastkernerror());
            out_line(buf);
            dispatch_async(dispatch_get_main_queue(), ^{ self.running = NO; });
            return;
        }
        out_line("内核缓存Ok");
        xpf_offsets_init();

        out_line("内核启动中…");
        int r2 = ds_run();
        if (r2 != 0) {
            snprintf(buf, sizeof(buf), "内核启动失败 rc=%d", r2);
            out_line(buf);
            dispatch_async(dispatch_get_main_queue(), ^{ self.running = NO; });
            return;
        }
        out_line("内核能力已就绪…");

        // 自动列出正在运行的 App 进程
        h5_list_apps();

        // 弹 H5GG 面板 + 自动把目标设成 CodeV
        dispatch_async(dispatch_get_main_queue(), ^{
            h5_attach_and_show();
            UIWindow *w = self.view.window;
            if (w) [w makeKeyWindow];   // H5GG 窗口上去了，把 key window 拿回来才能弹键盘
            self.running = NO;
        });
    });
}

@end
