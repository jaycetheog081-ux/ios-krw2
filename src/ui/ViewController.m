#import "ViewController.h"
#import "LogTextView.h"
#import "yh_kernel.h"

@interface ViewController ()
@property (nonatomic, strong) LogTextView *log;
@property (nonatomic, strong) UIButton *btn;
@property (nonatomic, assign) BOOL running;
@end

@implementation ViewController

static void out_line(const char *s) { log_write(s); }

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;
    log_init();

    self.btn = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.btn setTitle:@"初始化内核" forState:UIControlStateNormal];
    self.btn.titleLabel.font = [UIFont boldSystemFontOfSize:18];
    [self.btn addTarget:self action:@selector(run) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.btn];

    self.log = [[LogTextView alloc] init];
    [self.view addSubview:self.log];

    ds_set_progress_callback(out_line);
    ds_set_log_callback(out_line);
    out_line("Ready. Tap the button.");
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGFloat w = self.view.bounds.size.width, h = self.view.bounds.size.height;
    self.btn.frame = CGRectMake(16, 60, w - 32, 50);
    self.log.frame = CGRectMake(16, 126, w - 32, h - 150);
}

- (void)run {
    if (self.running) return;
    self.running = YES;
    out_line("Kernelcache start download / parse...");

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *doc = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        NSString *kc = [doc stringByAppendingPathComponent:@"kernelcache"];

        int rc = dlkerncache(kc.fileSystemRepresentation);
        if (rc != 0) {
            char buf[256];
            snprintf(buf, sizeof(buf), "Kernelcache failed: %s", lastkernerror());
            out_line(buf);
            self.running = NO;
            return;
        }
        out_line("Kernelcache parsed ok");
        xpf_offsets_init();

        out_line("Start KRW init");
        int r2 = ds_run();
        char buf[256];
        if (r2 != 0) {
            snprintf(buf, sizeof(buf), "KRW failed rc=%d", r2);
        } else {
            snprintf(buf, sizeof(buf), "KRW init success base=0x%llx slide=0x%llx",
                     ds_get_kernel_base(), ds_get_kernel_slide());
        }
        out_line(buf);
        self.running = NO;
    });
}

@end
