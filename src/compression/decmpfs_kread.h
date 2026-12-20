//
//  decmpfs_kread.h
//  ios-krw2 — active attempt at the Compression (CVE-2026-132470 / 112411)
//  uninitialised-memory disclosure via AppleFSCompressionTypeZlib.
//
//  Creates inline-decmpfs files (type 3: xattr-held zlib) whose header claims
//  a larger uncompressed size than the supplied zlib stream produces, reads
//  them back and scans the returned pages for kernel pointer residue.
//

#ifndef DECMPFS_KREAD_H
#define DECMPFS_KREAD_H

#ifdef __cplusplus
extern "C" {
#endif

/// Runs the decmpfs leak probe. Returns the number of kernel-pointer-looking
/// qwords found in the returned buffers (0 = nothing observed).
int decmpfs_kread_probe(void);

#ifdef __cplusplus
}
#endif

#endif /* DECMPFS_KREAD_H */
