//
//  ucred.h
//  darksword-kexploit-fun
//
//  Created by seo on 12/2/26.
//

#ifndef ucred_h
#define ucred_h

#include <stdio.h>
#include <stdint.h>
#include <sys/param.h>

// ref: xnu-12377.1.9/bsd/sys/ucred.h:155
typedef struct {
    uint32_t cr_uid;
    uint32_t cr_ruid;
    uint32_t cr_svuid;
    uint16_t cr_ngroups;
    uint16_t __cr_padding;
    uint32_t cr_groups[NGROUPS];
    uint32_t cr_rgid;
    uint32_t cr_svgid;
    uint32_t cr_gmuid;
    uint32_t cr_flags;
} posix_cred_t;

struct kstack_spin_gid_ctx {
    gid_t gid;
};

int patch_ucred_structure(void);

#endif /* ucred_h */
