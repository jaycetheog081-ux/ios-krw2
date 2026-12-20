//
//  decmpfs_kread.h
//  ios-krw2 — trigger for CVE-2026-132470 / CVE-2026-112411 (Compression,
//  AppleFSCompressionTypeZlib LZFSE decoder false DST_FULL -> uninitialised
//  kernel memory disclosure on iOS 27.0 – 27.2.1, fixed in 27.3).
//
//  Creates inline decmpfs type-11 (LZFSE) files with a malformed `bvxn`
//  block, sets UF_COMPRESSED, reads them back and scans the returned buffer
//  for uninitialised data / kernel-pointer-like qwords.
//

#ifndef DECMPFS_KREAD_H
#define DECMPFS_KREAD_H

#ifdef __cplusplus
extern "C" {
#endif

/// Runs the decmpfs LZFSE leak probe. Returns a positive count when
/// uninitialised/leak-like bytes were observed, 0 when nothing was seen.
int decmpfs_kread_probe(void);

#ifdef __cplusplus
}
#endif

#endif /* DECMPFS_KREAD_H */
