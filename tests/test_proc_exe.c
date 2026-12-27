/*
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#define _POSIX_C_SOURCE 200809L
#include "os/guest_proc.h"
#include "os/guest_run_priv.h"
#include "os/syscall_nr.h"
#include "os/syscalls_ext.h"
#include "os/threads.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define PATH_VA UINT64_C(0x100000)
#define STAT_VA (PATH_VA + 256U)
#define CARRY (SPARC64_CCR_ICC_C | SPARC64_CCR_XCC_C)

/* Use the runner's real guest memory and syscall dispatch. Inspect the
 * big-endian UAPI offsets independently of the stat serializers. */
static void check_stat(const sparc64_syscall_mem_t *mem, uint64_t nr,
    uint64_t out, uint64_t error, int link)
{
    sparc64_ctx_t ctx;
    uint8_t b[144];
    int wide = nr != SPARC64__NR_stat && nr != SPARC64__NR_lstat;
    sparc64_ctx_init(&ctx, 0x400100U);
    ctx.r[SPARC64_G1] = nr;
    if (nr == SPARC64__NR_fstatat64) {
        ctx.r[SPARC64_O0] = (uint64_t)SP_AT_FDCWD;
        ctx.r[SPARC64_O1] = PATH_VA;
        ctx.r[SPARC64_O2] = out;
        ctx.r[SPARC64_O3] = SP_AT_SYMLINK_NOFOLLOW;
    } else {
        ctx.r[SPARC64_O0] = PATH_VA;
        ctx.r[SPARC64_O1] = out;
    }
    assert(sparc64_handle_syscall(&ctx, mem) == 0);
    assert(ctx.r[SPARC64_O0] == error);
    assert((ctx.ccr & CARRY) == (error ? CARRY : 0U));
    if (error) {
        return;
    }
    assert(mem->read(mem->context, out, b, sizeof(b)));
    uint32_t mode = l2a_get_be32(b + (wide ? 24 : 16));
    uint64_t size = l2a_get_be64(b + (wide ? 48 : 40));
    if (link) {
        assert(mode == 0120777U && size == 0U);
        assert(wide ? l2a_get_be64(b + 16) == 1U :
            (b[20] == 0U && b[21] == 1U));
    } else {
        assert((mode & 0170000U) == 0100000U && size == 3U);
    }
}

int main(void)
{
    static guest_state_t g;
    sparc64_syscall_mem_t ops;
    const char path[] = "/proc/self/exe";
    char target[] = "_build/r8-exe-XXXXXX";
    int fd = mkstemp(target);
    assert(fd >= 0);
    assert(write(fd, "abc", 3) == 3);
    assert(close(fd) == 0);
    sparc64_space_init(&g.space, 64U);
    assert(sparc64_space_map(&g.space, PATH_VA, GUEST_ABI_PAGE_SIZE,
        SPARC64_MEM_READ | SPARC64_MEM_WRITE, 0));
    sysmem_ops(&g, &ops);
    sparc64_thread_big_lock();
    assert(ops.write(&g, PATH_VA, path, sizeof(path)));

    /* Negative: no guest image must not reveal the translator's link. */
    check_stat(&ops, SPARC64__NR_lstat, STAT_VA, 2U, 0);
    sparc64_guest_proc_note_exec(&g, target);
    check_stat(&ops, SPARC64__NR_lstat64, 0U, 14U, 0);

    /* Positive: ordinary lookups still return the actual target. */
    check_stat(&ops, SPARC64__NR_stat, STAT_VA, 0, 0);
    check_stat(&ops, SPARC64__NR_stat64, STAT_VA, 0, 0);

    /* Regression: nofollow must select the link before substitution. */
    check_stat(&ops, SPARC64__NR_lstat, STAT_VA, 0, 1);
    check_stat(&ops, SPARC64__NR_lstat64, STAT_VA, 0, 1);
    assert(unlink(target) == 0);
    check_stat(&ops, SPARC64__NR_fstatat64, STAT_VA, 0, 1);
    check_stat(&ops, SPARC64__NR_lstat64, STAT_VA, 0, 1);

    sparc64_guest_proc_forget(&g);
    sparc64_thread_big_unlock();
    sparc64_space_destroy(&g.space);
    puts("SPARC64 proc exe follow, errors and nofollow regression passed");
    return 0;
}
