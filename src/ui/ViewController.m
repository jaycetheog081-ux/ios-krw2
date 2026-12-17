#import "ViewController.h"
#import "LogTextView.h"
#import "yh_kernel.h"

void h5_attach_and_show(void);

@interface ViewController ()
@property (nonatomic, strong) LogTextView *log;
@property (nonatomic, strong) UIVisualEffectView *card;
@property (nonatomic, strong) UILabel *targetLabel;
@property (nonatomic, strong) UIButton *kernelBtn;
@property (nonatomic, strong) UIButton *startBtn;
@property (nonatomic, strong) UIButton *blockBtn;
@property (nonatomic, assign) BOOL running;
@end

@implementation ViewController

extern int g_log_quiet;

static void out_line(const char *s) {
    char t[1200];
    snprintf(t, sizeof(t), "%s\n", s);
    log_write(t);
}

- (UIButton *)pillButton:(NSString *)title action:(SEL)sel {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont systemFontOfSize:18 weight:UIFontWeightSemibold];
    b.backgroundColor = [UIColor colorWithRed:0.04 green:0.52 blue:1.0 alpha:1.0];
    b.layer.cornerRadius = 28;
    b.layer.cornerCurve = kCACornerCurveContinuous;
    [b addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:b];
    return b;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;
    log_init();
    log_load_tail(70);
    log_write("\n---- 新会话 ----\n");

    CAGradientLayer *bg = [CAGradientLayer layer];
    bg.colors = @[ (id)[UIColor colorWithWhite:0.07 alpha:1].CGColor,
                   (id)[UIColor colorWithWhite:0.015 alpha:1].CGColor ];
    bg.frame = self.view.bounds;
    [self.view.layer addSublayer:bg];

    self.card = [[UIVisualEffectView alloc] initWithEffect:
                 [UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemUltraThinMaterialDark]];
    self.card.layer.cornerRadius = 22;
    self.card.layer.cornerCurve = kCACornerCurveContinuous;
    self.card.layer.masksToBounds = YES;
    self.card.layer.borderWidth = 0.5;
    self.card.layer.borderColor = [UIColor colorWithWhite:1 alpha:0.12].CGColor;
    [self.view addSubview:self.card];

    self.log = [[LogTextView alloc] init];
    self.log.backgroundColor = UIColor.clearColor;
    self.log.textColor = [UIColor colorWithWhite:0.95 alpha:1];
    self.log.textContainerInset = UIEdgeInsetsMake(14, 12, 14, 12);
    [self.card.contentView addSubview:self.log];

    self.targetLabel = [[UILabel alloc] init];
    self.targetLabel.text = @"无畏契约 · 内透";
    self.targetLabel.textColor = [UIColor colorWithWhite:0.75 alpha:1];
    self.targetLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightMedium];
    self.targetLabel.textAlignment = NSTextAlignmentCenter;
    [self.view addSubview:self.targetLabel];

    self.kernelBtn = [self pillButton:@"初始化内核" action:@selector(run)];
    self.startBtn = [self pillButton:@"启动功能" action:@selector(startFeature)];
    self.startBtn.alpha = 0.45;
    self.startBtn.enabled = NO;
    self.blockBtn = [self pillButton:@"屏蔽" action:@selector(blockFeature)];
    self.blockBtn.alpha = 0.45;
    self.blockBtn.enabled = NO;

    ds_set_progress_callback(out_line);
    ds_set_log_callback(out_line);

    // 打开 App 自动初始化内核
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [self run];
    });
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGFloat w = self.view.bounds.size.width, h = self.view.bounds.size.height;
    CGFloat margin = 16;
    CGFloat cardTop = 96;
    CGFloat cardBottom = h - 276;
    self.card.frame = CGRectMake(margin, cardTop, w - margin * 2, cardBottom - cardTop);
    self.log.frame = self.card.contentView.bounds;

    self.targetLabel.frame = CGRectMake(margin, cardBottom + 16, w - margin * 2, 24);
    self.kernelBtn.frame = CGRectMake(margin, cardBottom + 62, w - margin * 2, 56);
    self.startBtn.frame = CGRectMake(margin, cardBottom + 128, w - margin * 2, 56);
    self.blockBtn.frame = CGRectMake(margin, cardBottom + 194, w - margin * 2, 56);
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    self.view.window.backgroundColor = UIColor.blackColor;
}

- (void)startFeature {
    if (!ds_is_ready()) {
        out_line("内核还没初始化");
        return;
    }
    if (self.running) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        out_line("扫 key 中…");
        int rc = yh_scan_key();
        out_line(rc == 0 ? "扫 key 完成（看上面候选）" : "扫 key 结束，没有候选");
    });
}

- (void)blockFeature {
    if (!ds_is_ready()) {
        out_line("内核还没初始化");
        return;
    }
    if (self.running) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        out_line("→ 原厂 pak");
        int rc = yh_pak_apply(0);
        char b[128];
        snprintf(b, sizeof(b), rc == 0 ? "✓ 已屏蔽（原厂）" : "✗ 写入失败 rc=%d", rc);
        out_line(b);
    });
}

- (void)run {
    if (self.running) return;
    self.running = YES;
    self.startBtn.enabled = NO;
    self.startBtn.alpha = 0.45;
    out_line("内核加载中…");

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        if (ds_is_ready()) {
            out_line("内核已就绪");
            dispatch_async(dispatch_get_main_queue(), ^{
                self.startBtn.enabled = YES;
                self.startBtn.alpha = 1.0;
                self.blockBtn.enabled = YES;
                self.blockBtn.alpha = 1.0;
                self.running = NO;
            });
            return;
        }

        NSString *doc = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        NSString *kc = [doc stringByAppendingPathComponent:@"kernelcache"];

        int rc = dlkerncache(kc.fileSystemRepresentation);
        char buf[256];
        if (rc != 0) {
            snprintf(buf, sizeof(buf), "Kernelcache failed: %s", lastkernerror());
            out_line(buf);
            dispatch_async(dispatch_get_main_queue(), ^{
                self.running = NO;
            });
            return;
        }
        out_line("内核缓存 OK");
        xpf_offsets_init();

        g_log_quiet = 1;
        out_line("内核启动中…");
        int r2 = ds_run();
        if (r2 != 0) {
            snprintf(buf, sizeof(buf), "KRW failed rc=%d", r2);
        } else {
            snprintf(buf, sizeof(buf), "KRW ready base=0x%llx slide=0x%llx",
                     ds_get_kernel_base(), ds_get_kernel_slide());
        }
        out_line(buf);

        dispatch_async(dispatch_get_main_queue(), ^{
            if (r2 == 0) {
                self.startBtn.enabled = YES;
                self.startBtn.alpha = 1.0;
                self.blockBtn.enabled = YES;
                self.blockBtn.alpha = 1.0;
                h5_attach_and_show();
            }
            self.running = NO;
        });
    });
}

@end
