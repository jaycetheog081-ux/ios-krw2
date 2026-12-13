//
//  csflags.h
//  darksword-kexploit-fun
//
//  Created by seo on 12/4/26.
//

#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>
#include <unistd.h>

#define CS_OPS_STATUS            0
#define CS_OPS_SET_STATUS        9

#define TF_PLATFORM (0x00000400)
#define CS_GET_TASK_ALLOW        0x00000004
#define CS_INSTALLER             0x00000008
#define CS_HARD                  0x00000100
#define CS_KILL                  0x00000200
#define CS_RESTRICT              0x00000800
#define CS_PLATFORM_BINARY       0x04000000
#define CS_DEBUGGED              0x10000000
#define CS_DATAVAULT_CONTROLLER  0x80000000

struct kstack_spin_csflags_ctx {
    pid_t our_pid;
    uint32_t csflags_value;
    volatile bool csflags_modified;
};

uint32_t get_csflags(void);
int patch_csflags(uint32_t flags);
