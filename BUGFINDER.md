# Bug Finder module (ios-krw2)

`src/bugfinder/bf.m` + the orange **Bug Finder** button in `ViewController`.
Passive / read-only — no kernel memory access, no exploit trigger.

## What it does on tap (`bf_run_hunt(NULL)`)

1. **Live kread-class CVE matrix** — for the running iOS version it prints
   every read/leak-class row from Apple advisories 150141 (iOS 27.3) and
   149230 (iOS 27.2) that is still live on this build (`device iOS < fixed`).
2. **IOKit surface scan** — enumerates `IOService` objects, filters names/classes
   by keyword (surface, jpeg, ave, hid, smb, apfs, compress, logging, display,
   gpu, ane, sep, usb, camera, dart, …), and attempts `IOServiceOpen` on each
   hit. `open=YES` means no entitlement gate on that user client from the app
   sandbox. Capped at 60 lines of output; totals always printed.
3. **Kernelcache kext inventory + kext delta** — reads `Documents/kernelcache`
   (the file `dlkerncache` downloads), decodes it with `kdecompress()`
   (XPF: IM4P/`krnl` + LZSS/LZFSE), parses `__PRELINK_INFO` and prints
   `KMBuildVersion` + relevant kext sizes. If `Documents/kernelcache.ref`
   exists it decodes that too and prints the **kext delta** (size changes
   sorted by magnitude) — first pass of the patch-diff pipeline.

## Known live kread candidates (27.0 – 27.2.1, fixed in 27.3)

| CVE | component | impact |
|---|---|---|
| CVE-2026-132470 | Compression | app may disclose kernel memory |
| CVE-2026-112411 | Compression | app may disclose kernel memory |
| CVE-2026-132557 | SMB | app may read kernel memory (integer overflow) |
| CVE-2026-132508 | Logging | attacker may read kernel memory (race) |
| CVE-2026-132539 | CoreIO | malicious USB device may read kernel memory |
| CVE-2026-113927 | IOHIDFamily | app may leak sensitive kernel state |
| CVE-2026-132416 | Kernel | app may determine kernel memory layout |

27.0 – 27.1 only (fixed in 27.2): CVE-2026-132412 / 65387 (AppleFSCompression),
113910 (Compression), 112466 / 112465 (AVEVideoEncoder), 112515 (IOHIDFamily),
112554 (IOStorageFamily), 112657 / 112665 (Kernel), 112479 (USB).

### Kernelcache delta lead (from the 27.2.1 → 27.3 kernelcache survey)

| kext | 27.2.1 | 27.3 | delta | candidate CVE |
|---|---|---|---|---|
| com.apple.iokit.IOHIDFamily | 630,520 | 630,813 | +293 | CVE-2026-113927 |
| com.apple.AppleFSCompression.AppleFSCompressionTypeZlib | 59,958 | 60,166 | +208 | CVE-2026-132470 / 112411 |

Kext-level only; the next step is function-level (`LC_FUNCTION_STARTS` +
capstone) diff on those two kexts. Put the two kernelcaches side by side
(`Documents/kernelcache`, `Documents/kernelcache.ref`) to get the delta from
the app.
