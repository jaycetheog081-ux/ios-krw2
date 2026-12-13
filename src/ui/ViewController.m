#import <UIKit/UIKit.h>
#import "yh_kernel.h"

@interface ViewController : UIViewController
@property (nonatomic, strong) UITextView *log;
@property (nonatomic, strong) UIButton *btn;
@property (nonatomic, assign) BOOL running;
@end

@implementation ViewController

static void append_log(const char *s) {
    dispatch_async(dispatch_get_main_queue(), ^{
        ViewController *vc = (ViewController *)[[UIApplication sharedApplication].keyWindow rootViewController];
        if ([vc isKindOfClass:[ViewController class]]) {
            vc.log.text = [vc.log.text stringByAppendingFormat:@"%s\n", s];
        }
    });
}

static void progress_cb(const char *msg) { append_log(msg); }

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;

    self.btn = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.btn setTitle:@"初始化内核" forState:UIControlStateNormal];
    self.btn.titleLabel.font = [UIFont boldSystemFontOfSize:18];
    [self.btn addTarget:self action:@selector(run) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.btn];

    self.log = [[UITextView alloc] init];
    self.log.backgroundColor = [UIColor colorWithWhite:0.08 alpha:1];
    self.log.textColor = UIColor.greenColor;
    self.log.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    self.log.editable = NO;
    [self.view addSubview:self.log];

    ds_set_progress_callback(progress_cb);
    ds_set_log_callback(progress_cb);
    append_log("就绪，点「初始化内核」");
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
    append_log("Kernelcache 开始下载 / 解析…");

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *doc = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        NSString *kc = [doc stringByAppendingPathComponent:@"kernelcache"];

        int rc = dlkerncache(kc.fileSystemRepresentation);
        if (rc != 0) {
            append_log([[NSString stringWithFormat:@"Kernelcache 失败：%s", lastkernerror()] UTF8String]);
            dispatch_async(dispatch_get_main_queue(), ^{ self.running = NO; });
            return;
        }

        append_log("Kernelcache 解析成功");
        xpf_offsets_init();

        append_log("开始初始化 KRW");
        int r2 = ds_run();
        if (r2 != 0) {
            append_log([[NSString stringWithFormat:@"KRW 失败 rc=%d", r2] UTF8String]);
        } else {
            append_log([[NSString stringWithFormat:@"KRW 初始化成功 base=0x%llx slide=0x%llx",
                         ds_get_kernel_base(), ds_get_kernel_slide()] UTF8String]);
        }
        dispatch_async(dispatch_get_main_queue(), ^{ self.running = NO; });
    });
}

@end
