//
//  kstack.h
//  darksword-kexploit-fun
//
//  Created by seo on 12/4/26.
//

#ifndef kstack_h
#define kstack_h

#include <stdio.h>

int kstack_seed_stack_freelist(void);
int kstack_park_workers(void);
void *kstack_find_mapping(uint64_t stack_kaddr);
uint32_t kstack_find_workers_on_our_stacks(void);
int kstack_release_worker(uint32_t idx, void (*spin_fn)(void *), void *spin_ctx);
int kstack_stop_worker(uint32_t idx);
int kstack_unpark_workers(void);

#endif /* kstack_h */
