# Bug-finder run — iOS 27.2.1 (24B156) vs 27.3 (24C69) kernelcache diff

Date: 2026-12-20. Host-side pass done by PORTOLAN. Artifacts are the plaintext
`kernelcache.release.iphone16` from `iPhone16,1` IPSWs, decompressed
(IM4P/`krnl` → LZFSE) and compared at kext and function level.

## Pipeline (reproducible)

1. Fetch `kernelcache.release.iphone16` entries from both IPSWs via HTTP range;
   inflate (zip deflate) → find `bvx2` LZFSE stream → `lzfse -decode`:
   - 27.2.1: 22,665,289 → 73,351,168 B ; 27.3: 22,774,004 → 73,646,080 B
2. Parse `__PRELINK_INFO` (XML plist): **263 kexts each, 64 with changed
   `_PrelinkExecutableSize`**.
3. For a kext: read its Mach-O header in `__PRELINK_TEXT`
   (`_PrelinkExecutableLoadAddr`), take `__TEXT_EXEC.__text`, parse
   `LC_FUNCTION_STARTS`, disassemble with capstone 4.0.2, normalise operands,
   match functions by mnemonic+register skeleton, pair the leftovers by
   similarity.
4. Tools used: `tools/bugfinder/{kc_tool.py,diff_kext.py,disas.c}`.

## Read-class CVE candidates on 27.0 – 27.2.1 (fixed in 27.3)

| CVE | component | class | kext delta 27.2.1 → 27.3 |
|---|---|---|---|
| CVE-2026-132470 / 112411 | Compression | app may disclose kernel memory (memory init) | `AppleFSCompression.AppleFSCompressionTypeZlib` 59,958 → 60,166 (**+208**) |
| CVE-2026-113927 | IOHIDFamily | app may leak sensitive kernel state (redaction) | `iokit.IOHIDFamily` 630,520 → 630,813 (**+293**) |
| CVE-2026-132557 | SMB | integer overflow → read kernel memory | no SMB kext present/changed → kernel proper |
| CVE-2026-132508 | Logging | race → read kernel memory | no logging kext changed → kernel proper |
| CVE-2026-132539 | CoreIO | USB OOB read → read kernel memory | not localised |
| CVE-2026-132416 | Kernel | determine kernel memory layout | kernel proper |

## Function-level results

### A. `com.apple.AppleFSCompression.AppleFSCompressionTypeZlib` (CVE-2026-132470 / 112411)

- `__TEXT_EXEC.__text`: 0x8d88 → 0x8e58 (**+0xd0 = 208 B**, the entire kext delta).
- 67 functions both sides; **65 identical** after operand normalisation.
- Changed: **one function at text+0x5404**
  - 27.2.1: size 0x154c (1,363 insns) @ `0xfffffff008aca280 + 0x5404`
  - 27.3:   size 0x1618 (1,414 insns) @ `0xfffffff008ad94c0 + 0x5404`
  - This is the zlib/stream decompression machine (checks stream magics
    `0x31787661`/`0x31787662` etc.). Register allocation is rewritten across the
    function; mnemonic-level alignment shows the real delta is at the **tail**:
    new code around 27.3 `0x68f8–0x6a14` reloads/authenticates pointers with
    PAC (`aut`+`brk #0xc472` guards), adds a pointer-null + equality gate and a
    `sub x12, x14, x13; cmp x12, w1, uxtw` length/bounds compare before the
    previous `ccmp` result path.
  - The second changed function (text+0x6f78 → 0x7044) differs only by a
    trailing zero word (padding) — ignore.
- Candidate bug: a length/state check in this decompression routine; the 27.3
  rewrite adds pointer/length validation where 27.2.1 proceeds. Next step:
  reverse the tail in 27.2.1 to find the unbounded value feeding the
  decompressor (likely the CVE-2026-132470/112411 uninitialised-output window).

### B. `com.apple.iokit.IOHIDFamily` (CVE-2026-113927)

- `__TEXT_EXEC.__text`: 0x7c6fc → 0x7c7b0 (**+0xb4 = 180 B**; full kext +293).
- 2,815 functions both sides; **2,797 identical** after normalisation.
- 18 changed old functions + 6 new 27.3 functions. Most changed candidates:

| old text off | old sz | old ins | new text off | new sz | new ins | ratio |
|---|---|---|---|---|---|---|
| 0x64340 | 0x508 | 322 | 0x6440c | 0x4e4 | 313 | 0.513 |
| 0x33658 | 0x1c4 | 113 | 0x336ac | 0x1d0 | 116 | 0.707 |
| 0x4a474 | 0x110 |  68 | 0x4a4d4 | 0x110 |  68 | 0.985 |
| 0x60694 | 0x3f8 | 254 | 0x606f4 | 0x450 | 276 | 0.909 |
| 0x31268 | 0x19c | 103 | 0x31298 | 0x1c0 | 112 | 0.865 |
| 0x624a4 | 0x178 |  94 | 0x6255c | 0x18c |  99 | 0.839 |
| 0x4d97c | 0x24c | 147 | 0x4d9dc | 0x24c | 147 | 0.993 |
| 0x17a14 | 0x214 | 133 | 0x17a14 | 0x200 | 128 | 0.958 |
| 0x32a04 | 0xbc0 | 752 | 0x32a58 | 0xbc0 | 752 | 0.999 |

  (other changed pairs: 0x30910, 0x77e0, 0x34958, 0x23188, 0x29230, 0x25444)
- New 27.3 functions: 0x4a340 (4 ins), 0x4a41c (23 ins), 0x4acd0 (21 ins),
  0x4ad24 (4 ins), 0x1b8f8 (19 ins), 0x1ba3c (19 ins).
- Pattern fits a redaction/log-path change spread across several HID reporting
  functions plus new small helper functions; the main candidate to start with is
  the large function at 0x64340 (0x508 B) or the ones near 0x60694 / 0x33658.

## What this is / is not

- It localises the **fix code** for two live kread-class bugs to specific
  functions in 27.2.1 — the point from which a trigger is derived.
- It is not a trigger or PoC: still needs the 27.2.1 function logic traversed
  backwards to an app-reachable input (an AppleFSCompression caller for A; an
  IOHIDFamily user-client / HID event path for B), tested on a 27.2.1 device.
- SMB (132557), Logging (132508), CoreIO (132539), Kernel layout (132416) are
  in kernel-proper text (`__TEXT_EXEC` outside kexts) — not diffed in this pass.

## Active attempt: `src/compression/decmpfs_kread.{h,m}`

Hypothesis: the 27.3 rewrite of `AppleFSCompressionTypeZlib` text+0x5404 added
pointer/length validation around the decode tail; 27.2.1 trusts the decmpfs
header's `uncompressed_size` against a shorter zlib stream and may return
partially-uninitialised pages. `decmpfs_kread_probe()` creates inline (type 3)
decmpfs files whose xattr carries a crafted header + short/truncated zlib
payload, reads them back through the kernel decmpfs path and scans the
returned buffer for kernel-pointer-shaped qwords. Called from the Bug Finder
button after `bf_run_hunt()`. Logs xattr errno if the sandbox/FS refuses it.
Not verified on device — this is the first trigger attempt for the bug.

## Update: root cause recovered for CVE-2026-132470 / 112411 (Compression)

The 27.2.1 -> 27.3 change in `AppleFSCompressionTypeZlib` text+0x5404 is the
**LZFSE container decoder** (`lzfse_decode`), not the zlib path. It handles
decmpfs types 11 (LZFSE inline xattr) and 12 (LZFSE resource fork), which map
through the kext table to internal algorithm `0x4ff` -> dispatcher mode
`0x801` -> `text+0x3cd4` -> `text+0x5404`.

Decmpfs type 11 payload is a raw LZFSE stream in the `com.apple.decmpfs` xattr
after the 16-byte disk header (`magic=0x636d7066`, `type=11`,
`uncompressed_size`). The kext's decmpfs fetch callback is `text+0x78cc`.

Bug in 27.0 – 27.2.1 (`text+0x5404`, `bvxn`/LZVN block branch):

- After `lzvn_decode()` returns, old code checks
  `src_used <= n_payload_bytes` and `dst_used <= n_raw_bytes`, updates state,
  and if `n_payload_bytes != 0` while `n_raw_bytes != 0` and
  `end_of_stream == 0` it returns `DST_FULL` (-2) **without checking that the
  destination pointer actually reached `dst_end`**.
- `lzvn_decode()` returns early with destination not full on a truncated
  payload or an invalid/undefined opcode (`udef`/`invalid_match_distance`).
- The wrapper at `text+0x3cd4` treats `-2` as "destination full" and returns
  the full destination capacity (`x1`) instead of the bytes actually written.
  `decmpfs_read_compressed()` only zeroes bytes **after** `bytes_read`, so the
  uninitialised tail of the destination page/UPL (or work buffer) is copied to
  the reading process.

27.3 adds the missing check at `text+0x68f8`: it authenticates
`src`/`src_end`/`dst`/`dst_end`, returns `DST_FULL` only when
`dst == dst_end`, returns an error when no progress was made, and otherwise
reports the real bytes written.

### Trigger (implemented in `src/compression/decmpfs_kread.m`)

1. Create a temp file.
2. `setxattr("com.apple.decmpfs")` with 16-byte header `{0x636d7066, type=11,
   uncompressed_size=0x1000}` followed by a 13-byte LZFSE stream:
   - `bvxn` magic (`62 76 78 6e`)
   - `n_raw_bytes = 0x1000`
   - `n_payload_bytes = 1`
   - payload byte `0x06` (EOS token; needs 8 bytes, so `lzvn_decode` returns
     immediately with 0 progress and `dst != dst_end`).
3. `chflags(path, UF_COMPRESSED)` (required for `decmpfs_file_is_compressed`).
4. `read()` the file; on vulnerable builds the decoder returns `DST_FULL`,
   fetch reports `0x1000` bytes read, and the kernel returns uninitialised
   page/work-buffer bytes to userspace.

A valid type-11 `bvx-` control file is also tested first to confirm the
decmpfs/chflags path is actually being exercised. The open-source LZFSE
decoder reproduces the same false `DST_FULL` result for the crafted stream
(returns `dst_size` while writing 0 bytes).
