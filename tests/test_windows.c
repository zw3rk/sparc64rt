/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "core/cpu.h"
#include "dbt/dbt.h"
#include "dbt/mem_sites.h"
#include "interp/interp.h"
#include "os/guest_run_priv.h"
#include "os/sync_sig.h"
#include "os/syscalls_sig.h"
#include "os/threads.h"

#define BASE UINT64_C(0x100100000)
#define STACK (BASE + 0x8000U)
#define SP (STACK - SPARC64_STACK_BIAS)
#define SAVE UINT32_C(0x81e00000)     /* save %g0, %g0, %g0 */
#define RESTORE UINT32_C(0x81e80000)  /* restore %g0, %g0, %g0 */
#define PUSH UINT32_C(0x9de3bf50)     /* save %sp, -176, %sp */

static guest_state_t guest;
static sparc64_ctx_t cpu;
static sparc64_dbt_t dbt;
static sparc64_syscall_mem_t storage;
static const sparc64_syscall_mem_t *ops;

static void start(unsigned cwp)
{
    sparc64_win_reset();
    sparc64_ctx_init(&cpu, BASE);
    cpu.cwp = cwp;
    cpu.cansave = SPARC64_NWINDOWS - 1U;
    cpu.r[SPARC64_SP] = SP;
}

static sparc64_step_result_t step(bool native, uint32_t word)
{
    uint8_t code[] = { (uint8_t)(word >> 24), (uint8_t)(word >> 16),
        (uint8_t)(word >> 8), (uint8_t)word };
    sparc64_step_result_t result;
    assert(sparc64_space_write_initial(&guest.space, cpu.pc, code, sizeof code));
    if (!native) {
        return sparc64_step(&cpu, &guest_mem_ops, &guest);
    }
    result = sparc64_dbt_step_one(&dbt, &cpu, &guest_mem_ops, &guest);
    assert(dbt.arena_published && dbt.arena_used != 0U);
    return result;
}

static void rotate(bool native, uint32_t word, unsigned expected)
{
    uint64_t pc = cpu.pc;
    assert(step(native, word).kind == SPARC64_STEP_CONTINUE);
    assert(cpu.pc == pc + 4 && cpu.npc == pc + 8);
    assert(cpu.cwp == expected);
}

static void direction(bool native)
{
    unsigned i;
    start(0);
    rotate(native, PUSH, 1);
    assert(cpu.r[SPARC64_SP] == SP - 176 && cpu.r[SPARC64_FP] == SP);
    rotate(native, RESTORE, 0);
    assert(cpu.r[SPARC64_SP] == SP);

    /* A failed fill must not rotate, forward inputs or write rd. */
    start(0);
    cpu.r[SPARC64_FP] = BASE + 0x10000 - SPARC64_STACK_BIAS;
    cpu.r[SPARC64_O0] = 99;
    sparc64_step_result_t r = step(native, RESTORE | (SPARC64_O0 << 25));
    assert(r.kind == SPARC64_STEP_TRAP && r.cause == SPARC64_TRAP_LOAD_ACCESS);
    assert(cpu.cwp == 0 && cpu.pc == BASE && cpu.r[SPARC64_O0] == 99);

    /* Wrap in both directions, evict a caller, then refill its L/I image. */
    start(7);
    for (i = 0; i < 10; ++i) {
        cpu.r[SPARC64_L0] = BASE + i;
        rotate(native, PUSH, i % 8);
    }
    for (i = 10; i > 0; --i) {
        rotate(native, RESTORE, (i + 6) % 8);
        assert(cpu.r[SPARC64_L0] == BASE + i - 1);
        assert(cpu.r[SPARC64_SP] == SP - (i - 1) * 176);
    }
}

static void outputs(bool native)
{
    unsigned i;
    start(0);
    for (i = 0; i < 8; ++i) {
        cpu.r[SPARC64_O0 + i] = BASE + i;
    }
    rotate(native, SAVE, 1);
    for (i = 0; i < 8; ++i) {
        /* Caller outputs alias inputs only. Fresh outputs must not leak. */
        assert(cpu.r[SPARC64_I0 + i] == BASE + i);
        assert(cpu.r[SPARC64_O0 + i] == 0);
        cpu.r[SPARC64_I0 + i] = BASE + 100 + i;
        cpu.r[SPARC64_O0 + i] = BASE + 200 + i;
    }
    rotate(native, RESTORE, 0);
    for (i = 0; i < 8; ++i) {
        assert(cpu.r[SPARC64_O0 + i] == BASE + 100 + i);
        cpu.r[SPARC64_O0 + i] = BASE + 300 + i;
    }
    /* Reuse the popped window after changing every caller output. */
    rotate(native, SAVE, 1);
    for (i = 0; i < 8; ++i) {
        assert(cpu.r[SPARC64_I0 + i] == BASE + 300 + i);
        assert(cpu.r[SPARC64_O0 + i] == BASE + 200 + i);
    }
    /* Destination writeback wins over the restored %o register. */
    rotate(native, RESTORE | (SPARC64_O0 << 25) | 0x202aU, 0);
    assert(cpu.r[SPARC64_O0] == 42);
    rotate(native, SAVE | (SPARC64_O0 << 25) | 0x2011U, 1);
    assert(cpu.r[SPARC64_I0] == 42 && cpu.r[SPARC64_O0] == 17);
}

static void signal_cwp(unsigned expected)
{
    uint64_t frame, pc = cpu.pc;
    unsigned cwp = cpu.cwp;
    uint8_t low;
    assert(sparc64_sync_sig_deliver(&cpu, ops, SPARC64_SIG_FPE,
        SPARC64_FPE_INTDIV, pc) == 0);
    frame = cpu.r[SPARC64_SP] + SPARC64_STACK_BIAS;
    /* Low byte of big-endian pt_regs.tstate. */
    assert(ops->read(ops->context, frame + 0x1c7, &low, 1));
    assert((low & 31U) == expected);
    assert(sparc64_sync_sig_return(&cpu, ops) == 0);
    assert(cpu.cwp == cwp && cpu.pc == pc);
}

static void signals(bool native)
{
    start(0);
    signal_cwp(7);
    rotate(native, PUSH, 1);
    cpu.r[SPARC64_O0] = BASE;
    signal_cwp(0);
    assert(cpu.r[SPARC64_O0] == BASE);
    rotate(native, RESTORE, 0);
    signal_cwp(7);
    rotate(native, PUSH, 1);
    assert(cpu.r[SPARC64_O0] == BASE);
}

int main(void)
{
    sparc64_space_init(&guest.space, 64U);
    assert(sparc64_space_map(&guest.space, BASE, 0x2000U,
        SPARC64_MEM_READ | SPARC64_MEM_EXEC, 0));
    assert(sparc64_space_map(&guest.space, STACK - 0x2000U, 0x4000U,
        SPARC64_MEM_READ | SPARC64_MEM_WRITE, 0));
    ops = sysmem_ops(&guest, &storage);
    sparc64_thread_big_lock();
    sparc64_tlb_init();
    sparc64_sync_sig_reset_all();
    assert(sparc64_sync_sig_install(SPARC64_SIG_FPE, BASE + 0x400, BASE + 0x600) == 0);
    assert(sparc64_dbt_init(&dbt) == 0);
    direction(false);
    direction(true);
    outputs(false);
    outputs(true);
    signals(false);
    signals(true);
    sparc64_dbt_fini(&dbt);
    sparc64_thread_big_unlock();
    sparc64_space_destroy(&guest.space);
    puts("PASS V9 CWP, spill/fill, output reuse and signal ABI (interp + DBT)");
    return 0;
}
