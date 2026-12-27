/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "os/guest_proc.h"
#include "os/guest_run_priv.h"
#include "os/syscall_nr.h"
#include "os/threads.h"

static guest_state_t guest;
static sparc64_syscall_mem_t mem;

static void test_heap_tail(void)
{
    const uint64_t base = 0x100000U, dest = 0x200000U;
    const uint64_t page = GUEST_ABI_PAGE_SIZE;
    const uint64_t end = base + 2U * page - 1U;
    unsigned char byte = 0x42;
    guest.brk_base = guest.brk_cur = base;
    /* Positive: brk alone grows and shrinks the heap. */
    assert(mem.do_brk(&guest, end) == (long)end);
    assert(mem.do_brk(&guest, base) == (long)base);
    for (int op = 0; op < 3; op++) {
        assert(mem.do_brk(&guest, end) == (long)end);
        assert(mem.write(&guest, base, &byte, 1));
        /* Negative: invalid unmap leaves both pages and break intact. */
        assert(mem.do_munmap(&guest, base + 1U, page) == -EINVAL);
        assert(mem.do_brk(&guest, 0) == (long)end);
        assert(mem.read(&guest, end - 1U, &byte, 1));
        /* Regression: unmap, shrink and fixed move all discard the
         * page containing the break without changing brk(0). */
        if (op == 0) {
            assert(mem.do_munmap(&guest, base + page, page) == 0);
        } else {
            sparc64_ctx_t cpu;
            sparc64_ctx_init(&cpu, 0x400100U);
            cpu.r[SPARC64_G1] = SPARC64__NR_mremap;
            cpu.r[SPARC64_O0] = base;
            cpu.r[SPARC64_O1] = 2U * page;
            cpu.r[SPARC64_O2] = page;
            cpu.r[SPARC64_O3] = op == 1 ? 0U : 3U;
            cpu.r[SPARC64_O4] = dest;
            assert(sparc64_handle_syscall(&cpu, &mem) == 0);
            assert(cpu.r[SPARC64_O0] == (op == 1 ? base : dest));
            if (op == 2) {
                assert(mem.read(&guest, dest, &byte, 1));
                assert(!mem.read(&guest, base, &byte, 1));
            }
        }
        assert(!mem.read(&guest, end - 1U, &byte, 1));
        assert(mem.do_brk(&guest, 0) == (long)end);
        assert(mem.do_brk(&guest, base) == (long)base);
    }
}

static void test_snapshots(void)
{
    static char arg[65536];
    char *args[] = {arg, arg};
    uint64_t key = 0;
    char buf[4096];
    const char *cmd = "/proc/self/cmdline";
    const char *maps = "/proc/self/maps";
    int fd;
    /* Negative: missing cmdline and write requests are rejected. */
    assert(sparc64_guest_proc_openat(&guest, &mem, cmd, O_RDONLY) == -ENOENT);
    assert(sparc64_guest_proc_openat(&guest, &mem, maps, O_WRONLY) == -EACCES);
    assert(sparc64_guest_proc_openat(&guest, &mem, cmd, O_RDWR) == -EACCES);
    /* Positive: flags, independent read position and read-only access. */
    fd = (int)sparc64_guest_proc_openat(&guest, &mem, maps,
        O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    assert(fd >= 0 && (fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
    assert((fcntl(fd, F_GETFL) & O_NONBLOCK) != 0);
    assert(write(fd, "!", 1) == -1 && errno == EBADF);
    assert(read(fd, buf, 6) == 6 && memcmp(buf, "200000", 6) == 0);
    assert(lseek(fd, 0, SEEK_SET) == 0);
    assert(read(fd, buf, 6) == 6 && memcmp(buf, "200000", 6) == 0);
    assert(close(fd) == 0);
    /* Regression: larger than a blocking pipe, with embedded NULs. */
    memset(arg, 'x', sizeof(arg) - 1U);
    assert(sparc64_guest_proc_note_stack(&guest, args, 2U, &key, &key,
        0U, 0U, 0U, 0U) == 0);
    fd = (int)sparc64_guest_proc_openat(&guest, &mem, cmd, O_RDONLY);
    assert(fd >= 0 && fcntl(fd, F_GETFD) == 0);
    assert(lseek(fd, 0, SEEK_END) == (off_t)(2U * sizeof(arg)));
    assert(lseek(fd, sizeof(arg) - 2, SEEK_SET) == (off_t)sizeof(arg) - 2);
    assert(read(fd, buf, 3) == 3 && memcmp(buf, "x\0x", 3) == 0);
    assert(close(fd) == 0);
    for (unsigned i = 0; i < 4096; i++) {
        assert(sparc64_space_map(&guest.space, 0x400000U + i * 8192U,
            4096U, SPARC64_MEM_READ, false));
    }
    fd = (int)sparc64_guest_proc_openat(&guest, &mem, maps, O_RDONLY);
    assert(fd >= 0);
    assert(lseek(fd, 0, SEEK_END) > 131072);
    assert(lseek(fd, 0, SEEK_SET) == 0);
    unsigned lines = 0;
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i < n; i++) {
            lines += buf[i] == '\n';
        }
    }
    assert(n == 0 && lines == 4097U);
    assert(close(fd) == 0);
}

int main(void)
{
    sparc64_space_init(&guest.space, 64U);
    sysmem_ops(&guest, &mem);
    sparc64_thread_big_lock();
    test_heap_tail();
    alarm(15);
    test_snapshots();
    alarm(0);
    sparc64_guest_proc_forget(&guest);
    sparc64_thread_big_unlock();
    sparc64_space_destroy(&guest.space);
    puts("PASS SPARC64 heap-tail VM operations and large proc snapshots");
    return 0;
}
