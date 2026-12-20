#import "ViewController.h"
#import "LogTextView.h"
#import "yh_kernel.h"
#import "../bugfinder/bf.h"
#import "../compression/decmpfs_kread.h"
#import <AVFoundation/AVFoundation.h>

void h5_attach_and_show(void);
int  h5_list_apps(void);
int  h5_select_pid(int pid);
NSArray *h5_apps(void);

static float g_espBoxes[32 * 4];
static int   g_espBoxN = 0;

@interface ESPView : UIView
@end
@implementation ESPView
- (void)drawRect:(CGRect)rect {
    if (g_espBoxN <= 0) return;
    CGContextRef c = UIGraphicsGetCurrentContext();
    if (!c) return;
    CGContextSetRGBStrokeColor(c, 0.0, 1.0, 0.2, 1.0);
    CGContextSetLineWidth(c, 1.5);
    for (int i = 0; i < g_espBoxN; i++) {
        CGRect r = CGRectMake(g_espBoxes[i*4], g_espBoxes[i*4+1], g_espBoxes[i*4+2], g_espBoxes[i*4+3]);
        CGContextStrokeRect(c, r);
    }
}
@end

@interface ViewController () <UIPickerViewDataSource, UIPickerViewDelegate>
@property (nonatomic, strong) LogTextView *log;
@property (nonatomic, strong) UIButton *chooseBtn;
@property (nonatomic, strong) UIButton *okBtn;
@property (nonatomic, strong) UIView *pickerPanel;
@property (nonatomic, strong) UIPickerView *picker;
@property (nonatomic, strong) NSArray *apps;
@property (nonatomic, assign) NSInteger picked;
@property (nonatomic, assign) BOOL running;
@property (nonatomic, strong) UIButton *espBtn;
@property (nonatomic, strong) UIButton *bugBtn;
@property (nonatomic, strong) UIWindow *espWin;
@property (nonatomic, strong) ESPView *espView;
@property (nonatomic, strong) CADisplayLink *espLink;
@property (nonatomic, strong) AVAudioPlayer *silent;
@property (nonatomic, strong) NSTimer *bgTimer;
@property (nonatomic, assign) UIBackgroundTaskIdentifier bgTask;
@property (nonatomic, assign) BOOL espOn;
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

    self.chooseBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.chooseBtn setTitle:@"点击选择进程" forState:UIControlStateNormal];
    [self.chooseBtn setTitleColor:[UIColor colorWithWhite:0.08 alpha:1] forState:UIControlStateNormal];
    self.chooseBtn.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightMedium];
    self.chooseBtn.backgroundColor = [UIColor whiteColor];
    self.chooseBtn.layer.cornerRadius = 8;
    self.chooseBtn.layer.borderWidth = 1;
    self.chooseBtn.layer.borderColor = [UIColor colorWithWhite:0.75 alpha:1].CGColor;
    [self.chooseBtn addTarget:self action:@selector(openPicker) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.chooseBtn];

    self.okBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.okBtn setTitle:@"确认" forState:UIControlStateNormal];
    [self.okBtn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    self.okBtn.titleLabel.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
    self.okBtn.backgroundColor = [UIColor colorWithRed:0.18 green:0.62 blue:0.36 alpha:1.0];
    self.okBtn.layer.cornerRadius = 8;
    [self.okBtn addTarget:self action:@selector(onConfirm) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.okBtn];

    self.espBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.espBtn setTitle:@"启动透视" forState:UIControlStateNormal];
    [self.espBtn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    self.espBtn.titleLabel.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
    self.espBtn.backgroundColor = [UIColor colorWithRed:0.13 green:0.42 blue:0.78 alpha:1.0];
    self.espBtn.layer.cornerRadius = 8;
    [self.espBtn addTarget:self action:@selector(espTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.espBtn];

    self.bugBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.bugBtn setTitle:@"Bug Finder" forState:UIControlStateNormal];
    [self.bugBtn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    self.bugBtn.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightSemibold];
    self.bugBtn.backgroundColor = [UIColor colorWithRed:0.80 green:0.42 blue:0.10 alpha:1.0];
    self.bugBtn.layer.cornerRadius = 8;
    [self.bugBtn addTarget:self action:@selector(bugTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.bugBtn];

    self.bgTask = UIBackgroundTaskInvalid;

    // 滚轮选择面板（默认藏屏幕下方）
    self.pickerPanel = [[UIView alloc] init];
    self.pickerPanel.backgroundColor = [UIColor colorWithRed:0.95 green:0.95 blue:0.95 alpha:1];
    self.pickerPanel.hidden = YES;
    [self.view addSubview:self.pickerPanel];

    self.picker = [[UIPickerView alloc] init];
    self.picker.dataSource = self;
    self.picker.delegate = self;
    self.picker.backgroundColor = [UIColor colorWithWhite:1 alpha:1];
    [self.pickerPanel addSubview:self.picker];

    UIButton *done = [UIButton buttonWithType:UIButtonTypeSystem];
    [done setTitle:@"完成" forState:UIControlStateNormal];
    done.titleLabel.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
    [done addTarget:self action:@selector(closePicker) forControlEvents:UIControlEventTouchUpInside];
    done.tag = 77;
    [self.pickerPanel addSubview:done];

    ds_set_progress_callback(out_line);
    ds_set_log_callback(out_line);

    // 打开 App 自动初始化内核
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [self run];
    });
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGFloat w = self.view.bounds.size.width, h = self.view.bounds.size.height;
    CGFloat margin = 12;
    CGFloat bottom = 70;
    CGFloat btnY = h - bottom - 44;
    CGFloat btnW = (w - margin * 3) / 2;
    self.espBtn.frame = CGRectMake(margin, btnY, btnW, 36);
    self.bugBtn.frame = CGRectMake(margin * 2 + btnW, btnY, btnW, 36);
    self.log.frame = CGRectMake(margin, 58, w - margin * 2, h - bottom - 44 - 58 - 4);

    CGFloat y = h - bottom;
    self.okBtn.frame = CGRectMake(w - margin - 62, y + 6, 62, 36);
    self.chooseBtn.frame = CGRectMake(margin, y + 6, self.okBtn.frame.origin.x - margin - 8, 36);

    CGFloat ph = 230;
    self.pickerPanel.frame = CGRectMake(0, h - ph, w, ph);
    UIButton *done = [self.pickerPanel viewWithTag:77];
    done.frame = CGRectMake(w - 70, 2, 60, 32);
    self.picker.frame = CGRectMake(0, 34, w, ph - 34);
}

- (void)openPicker {
    self.apps = h5_apps();
    if (!self.apps.count) {
        out_line("进程列表还没读到，稍等");
        return;
    }
    [self.picker reloadAllComponents];
    [self.picker selectRow:self.picked inComponent:0 animated:NO];
    self.pickerPanel.hidden = NO;
    [self.view bringSubviewToFront:self.pickerPanel];
}

- (void)closePicker {
    if (self.apps.count) {
        NSDictionary *d = self.apps[self.picked];
        [self.chooseBtn setTitle:[NSString stringWithFormat:@"%@  (pid %@)", d[@"name"], d[@"pid"]]
                        forState:UIControlStateNormal];
    }
    self.pickerPanel.hidden = YES;
}

- (NSInteger)numberOfComponentsInPickerView:(UIPickerView *)pv { return 1; }
- (NSInteger)pickerView:(UIPickerView *)pv numberOfRowsInComponent:(NSInteger)c { return self.apps.count; }
- (NSString *)pickerView:(UIPickerView *)pv titleForRow:(NSInteger)row forComponent:(NSInteger)c {
    NSDictionary *d = self.apps[row];
    return [NSString stringWithFormat:@"%@   (pid %@)", d[@"name"], d[@"pid"]];
}
- (NSAttributedString *)pickerView:(UIPickerView *)pv attributedTitleForRow:(NSInteger)row forComponent:(NSInteger)c {
    NSDictionary *d = self.apps[row];
    NSString *t = [NSString stringWithFormat:@"%@   (pid %@)", d[@"name"], d[@"pid"]];
    return [[NSAttributedString alloc] initWithString:t attributes:@{
        NSFontAttributeName: [UIFont systemFontOfSize:18],
        NSForegroundColorAttributeName: [UIColor blackColor]
    }];
}
- (void)pickerView:(UIPickerView *)pv didSelectRow:(NSInteger)row inComponent:(NSInteger)c {
    self.picked = row;
}

- (void)onConfirm {
    self.apps = h5_apps();
    if (!self.apps.count) { out_line("进程列表还没读到"); return; }
    if (self.picked < 0 || self.picked >= (NSInteger)self.apps.count) {
        out_line("先点上面选择进程");
        return;
    }
    NSDictionary *d = self.apps[self.picked];
    int pid = [d[@"pid"] intValue];
    int ok = ds_is_ready() ? h5_select_pid(pid) : 0;
    char b[160];
    if (ok) {
        snprintf(b, sizeof(b), "目标已选：%s (pid=%d)", [d[@"name"] UTF8String], pid);
        out_line(b);
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            yh_esp_probe();
        });
    } else {
        snprintf(b, sizeof(b), "选进程失败：%s (pid=%d)", [d[@"name"] UTF8String], pid);
        out_line(b);
    }
}

#pragma mark - 透视

- (void)espTapped {
    if (!self.espOn) {
        int rc = yh_esp_start();
        if (rc != 0) { out_line("透视启动失败：先选进程再确认"); return; }
        [self espShowWindow:YES];
        if (!self.espLink) {
            self.espLink = [CADisplayLink displayLinkWithTarget:self selector:@selector(espTick)];
            [self.espLink addToRunLoop:NSRunLoop.mainRunLoop forMode:NSRunLoopCommonModes];
        }
        self.espLink.paused = NO;
        [self keepAlive:YES];
        self.espOn = YES;
        [self.espBtn setTitle:@"停止透视" forState:UIControlStateNormal];
        out_line("透视已启动");
    } else {
        self.espOn = NO;
        self.espLink.paused = YES;      // 不销毁，只暂停（避免停止时崩）
        g_espBoxN = 0; [self.espView setNeedsDisplay];
        [self espShowWindow:NO];
        [self.espBtn setTitle:@"启动透视" forState:UIControlStateNormal];
        out_line("透视已停止");
    }
}

- (void)bugTapped {
    out_line("Bug Finder: 扫描中…");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        bf_run_hunt(NULL);
        // Active attempt at the Compression (CVE-2026-132470/112411) leak:
        // crafted inline-decmpfs files -> AppleFSCompressionTypeZlib -> scan.
        decmpfs_kread_probe();
    });
}

- (void)espTick {
    int n = yh_esp_frame(g_espBoxes, 32);
    g_espBoxN = n > 0 ? n : 0;
    static int lastN = -2;
    if (n != lastN) {
        lastN = n;
        char b[64];
        snprintf(b, sizeof(b), "[v3] 框数=%d", n > 0 ? n : 0);
        out_line(b);
    }
    [self.espView setNeedsDisplay];
}

- (void)espShowWindow:(BOOL)show {
    if (show) {
        if (self.espWin) { self.espWin.hidden = NO; return; }
        UIWindow *w = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
        w.windowLevel = UIWindowLevelAlert + 10.0;
        w.backgroundColor = [UIColor clearColor];
        w.userInteractionEnabled = NO;
        UIViewController *vc = [[UIViewController alloc] init];
        vc.view.backgroundColor = [UIColor clearColor];
        vc.view.userInteractionEnabled = NO;
        self.espView = [[ESPView alloc] initWithFrame:UIScreen.mainScreen.bounds];
        self.espView.backgroundColor = [UIColor clearColor];
        self.espView.userInteractionEnabled = NO;
        self.espView.opaque = NO;
        [vc.view addSubview:self.espView];
        w.rootViewController = vc;
        w.hidden = NO;
        self.espWin = w;
    } else if (self.espWin) {
        self.espWin.hidden = YES;
    }
}

- (void)renewBg {
    if (self.bgTask != UIBackgroundTaskInvalid) {
        [UIApplication.sharedApplication endBackgroundTask:self.bgTask];
        self.bgTask = UIBackgroundTaskInvalid;
    }
    __weak typeof(self) ws = self;
    self.bgTask = [UIApplication.sharedApplication beginBackgroundTaskWithExpirationHandler:^{
        __strong typeof(ws) ss = ws; if (!ss) return;
        [UIApplication.sharedApplication endBackgroundTask:ss.bgTask];
        ss.bgTask = UIBackgroundTaskInvalid;
    }];
}

- (void)keepAlive:(BOOL)on {
    if (on) {
        AVAudioSession *s = [AVAudioSession sharedInstance];
        [s setCategory:AVAudioSessionCategoryPlayback withOptions:AVAudioSessionCategoryOptionMixWithOthers error:nil];
        [s setActive:YES error:nil];
        NSMutableData *d = [NSMutableData dataWithLength:44100 * 2 * 2];
        self.silent = [[AVAudioPlayer alloc] initWithData:d error:nil];
        self.silent.numberOfLoops = -1;
        [self.silent play];
        if (!self.bgTimer) {
            __weak typeof(self) ws = self;
            self.bgTimer = [NSTimer scheduledTimerWithTimeInterval:20.0 repeats:YES block:^(NSTimer *t) {
                __strong typeof(ws) ss = ws; if (!ss) return;
                [ss renewBg];
            }];
        }
        [self renewBg];
    } else {
        [self.silent stop]; self.silent = nil;
        [self.bgTimer invalidate]; self.bgTimer = nil;
        if (self.bgTask != UIBackgroundTaskInvalid) {
            [UIApplication.sharedApplication endBackgroundTask:self.bgTask];
            self.bgTask = UIBackgroundTaskInvalid;
        }
    }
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

        dispatch_async(dispatch_get_main_queue(), ^{
            self.running = NO;
        });
    });
}

@end
