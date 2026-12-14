//
//  yh_fetch.m
//  ios-krw2 / kernelcache 下载
//
//  对照 grabkernel2：
//    api.appledb.dev/ios/<device>;<build>.json -> sources[].links[].url -> IPSW
//    -> Range 取尾 -> 解析 zip 中央目录 -> 抽 kernelcache -> inflate -> 写盘
//

#import <Foundation/Foundation.h>
#import <zlib.h>
#import <string.h>
#import <stdarg.h>

#import "yh_kernel.h"

extern void log_write(const char *msg);
static void netlog(const char *fmt, ...) {
    char b[400];
    va_list ap; va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    size_t n = strlen(b);
    if (n < sizeof(b) - 1) { b[n] = 10; b[n+1] = 0; }
    log_write(b);
}

static NSData *http(NSString *url, NSString *range) {
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    req.timeoutInterval = 60;
    if (range) [req setValue:range forHTTPHeaderField:@"Range"];
    __block NSData *out = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDataTask *t = [[NSURLSession sharedSession] dataTaskWithRequest:req
        completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            NSInteger code = [r isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)r).statusCode : -1;
            netlog("[http] %ld len=%lu err=%s", (long)code, (unsigned long)d.length, e ? e.localizedDescription.UTF8String : "-");
            if (!e && d.length) out = d;
            dispatch_semaphore_signal(sem);
        }];
    [t resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 120ULL * NSEC_PER_SEC));
    return out;
}

static NSString *firmware_url(NSString *device, NSString *build) {
    if (!device.length || !build.length) return nil;
    NSString *api = [NSString stringWithFormat:@"https://api.appledb.dev/ios/%@;%@.json", device, build];
    netlog("[fw] GET %s", api.UTF8String);
    NSData *d = http(api, nil);
    if (!d) { setkernerror("firmware api no data"); return nil; }

    NSDictionary *j = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
    if (![j isKindOfClass:[NSDictionary class]]) {
        netlog("[fw] json parse failed, head=%s", [[[NSString alloc] initWithData:[d subdataWithRange:NSMakeRange(0, MIN(d.length, 160))] encoding:NSUTF8StringEncoding] UTF8String]);
        setkernerror("firmware json invalid");
        return nil;
    }

    NSArray *sources = j[@"sources"];
    if (![sources isKindOfClass:[NSArray class]]) {
        netlog("[fw] no sources, keys=%s", [[[j allKeys] componentsJoinedByString:@","] UTF8String]);
        setkernerror("firmware json has no sources");
        return nil;
    }
    netlog("[fw] sources=%lu", (unsigned long)sources.count);

    for (NSDictionary *src in sources) {
        if (![src isKindOfClass:[NSDictionary class]]) continue;
        NSString *type = src[@"type"];
        if (type && ![type isEqualToString:@"ipsw"]) continue;
        NSArray *links = src[@"links"];
        if (![links isKindOfClass:[NSArray class]]) continue;
        for (NSDictionary *l in links) {
            NSString *u = l[@"url"];
            if (u.length) return u;
        }
    }
    return nil;
}

static uint32_t rd32(const uint8_t *p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }
static uint16_t rd16(const uint8_t *p) { return p[0] | (p[1] << 8); }

char *grab_kernelcache(const char *device, const char *build, const char *destDir) {
    NSString *url = firmware_url([NSString stringWithUTF8String:device], [NSString stringWithUTF8String:build]);
    if (!url) { setkernerror("no firmware url for %s;%s", device, build); return NULL; }
    printf("[grab] firmware: %s\n", url.UTF8String);

    // 取尾部拿 EOCD
    NSData *tail = http(url, @"bytes=-131072");
    if (tail.length < 22) { setkernerror("tail fetch failed"); return NULL; }

    const uint8_t *tb = tail.bytes;
    NSInteger eocd = -1;
    for (NSInteger i = (NSInteger)tail.length - 22; i >= 0; i--) {
        if (rd32(tb + i) == 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) { setkernerror("no EOCD"); return NULL; }

    uint32_t cdSize = rd32(tb + eocd + 12);
    uint32_t cdOff  = rd32(tb + eocd + 16);
    uint16_t total  = rd16(tb + eocd + 10);

    // zip64 修正
    if (cdOff == 0xFFFFFFFF || total == 0xFFFF) {
        for (NSInteger i = eocd - 20; i >= 0; i--) {
            if (rd32(tb + i) == 0x07064b50) {
                uint64_t z64 = 0;
                memcpy(&z64, tb + i + 8, 8);
                NSData *z = http(url, [NSString stringWithFormat:@"bytes=%llu-%llu", z64, z64 + 56]);
                if (z.length >= 56 && rd32(z.bytes) == 0x06064b50) {
                    uint64_t sz = 0, off = 0;
                    memcpy(&sz, z.bytes + 32, 8);
                    memcpy(&off, z.bytes + 48, 8);
                    NSData *cd = http(url, [NSString stringWithFormat:@"bytes=%llu-%llu", off, off + sz - 1]);
                    if (cd.length) { tail = cd; tb = tail.bytes; eocd = 0; cdOff = 0; cdSize = (uint32_t)sz; total = 0; if (cdSize == 0) return NULL; }
                }
                break;
            }
        }
    }

    // 常规：中央目录不在 tail 里则单独取
    NSData *cd = nil;
    if (cdSize > 0 && cdSize < (64u << 20)) {
        cd = http(url, [NSString stringWithFormat:@"bytes=%u-%u", cdOff, cdOff + cdSize - 1]);
    }
    if (!cd || cd.length < 46) { setkernerror("central directory fetch failed"); return NULL; }

    const uint8_t *cb = cd.bytes;
    NSUInteger p = 0;
    NSString *target = nil;
    uint32_t targetSize = 0, targetMethod = 0;
    uint64_t targetLocal = 0;

    while (p + 46 <= cd.length) {
        uint16_t nlen = rd16(cb + p + 28), elen = rd16(cb + p + 30), clen = rd16(cb + p + 32);
        if (p + 46 + nlen > cd.length) break;
        NSString *name = [[NSString alloc] initWithBytes:cb + p + 46 length:nlen encoding:NSUTF8StringEncoding];
        if (name && [name containsString:@"kernelcache"] && ![name hasSuffix:@"/"]) {
            target = name;
            targetMethod = rd16(cb + p + 10);
            targetSize = rd32(cb + p + 20);
            targetLocal = rd32(cb + p + 42);
            break;
        }
        p += 46 + nlen + elen + clen;
    }

    if (!target) { setkernerror("kernelcache entry not found in ipsw"); return NULL; }
    printf("[grab] entry: %s (%u bytes, method %u)\n", target.UTF8String, targetSize, targetMethod);

    // 取 local header + 数据
    NSData *lh = http(url, [NSString stringWithFormat:@"bytes=%llu-%llu", targetLocal, targetLocal + 29]);
    if (lh.length < 30) { setkernerror("local header fetch failed"); return NULL; }
    const uint8_t *lb = lh.bytes;
    uint16_t lnl = rd16(lb + 26), lex = rd16(lb + 28);
    uint64_t dataOff = targetLocal + 30 + lnl + lex;

    NSData *comp = http(url, [NSString stringWithFormat:@"bytes=%llu-%llu", dataOff, dataOff + targetSize - 1]);
    if (!comp || comp.length < targetSize) { setkernerror("payload fetch failed"); return NULL; }

    NSData *plain = comp;
    if (targetMethod == 8) {
        z_stream zs = {0};
        if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) { setkernerror("inflate init"); return NULL; }
        NSMutableData *out = [NSMutableData dataWithLength:1 << 24];
        zs.next_in = (Bytef *)comp.bytes;
        zs.avail_in = (uInt)comp.length;
        zs.next_out = out.mutableBytes;
        zs.avail_out = (uInt)out.length;
        int rc = inflate(&zs, Z_FINISH);
        if (rc != Z_STREAM_END) { inflateEnd(&zs); setkernerror("inflate failed %d", rc); return NULL; }
        out.length = zs.total_out;
        inflateEnd(&zs);
        plain = out;
    }

    NSString *outPath = [NSString stringWithFormat:@"%s/kernelcache", destDir];
    if (![plain writeToFile:outPath atomically:YES]) { setkernerror("write failed"); return NULL; }

    printf("[grab] wrote %s (%lu bytes)\n", outPath.UTF8String, (unsigned long)plain.length);
    return strdup(outPath.fileSystemRepresentation);
}
