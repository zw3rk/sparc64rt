/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Native JMPL/RETURN fault exits (R6-S3-01) and delayed control transfers
 * with a pending nonsequential nPC (R6-S3-09).
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "core/cpu.h"
#include "dbt/dbt.h"
#include "os/guest_run_priv.h"
#include "os/sync_sig.h"
#include "os/syscall_nr.h"
#include "os/syscalls_sig.h"
#include "os/threads.h"

#define BASE UINT64_C(0x100100000)
#define STACK (BASE + 0x8000U)
#define JMPL UINT32_C(0x81c04000)   /* jmpl %g1, %g0 */
#define RETURN UINT32_C(0x81c84000) /* return %g1 */
#define DIV UINT32_C(0x86688000)    /* udivx %g2, %g0, %g3 */
#define TA UINT32_C(0x91d0206d)
#define BA UINT32_C(0x10800000)
#define ANNUL UINT32_C(0x20000000)

enum mode { INTERP, STEP, RUN };
static guest_state_t guest;
static sparc64_ctx_t cpu;
static sparc64_dbt_t single, blocks;
static sparc64_syscall_mem_t storage;
static const sparc64_syscall_mem_t *ops;
extern uintptr_t delay_host_sp(void);

static void put(uint64_t pc, uint32_t word)
{
    uint8_t bytes[] = { (uint8_t)(word >> 24), (uint8_t)(word >> 16),
        (uint8_t)(word >> 8), (uint8_t)word };
    assert(sparc64_space_write_initial(&guest.space, pc, bytes, sizeof bytes));
}

static uint64_t read_be(uint64_t addr, unsigned size)
{
    uint8_t bytes[8];
    uint64_t value = 0U;
    unsigned i;
    assert(size <= sizeof bytes && ops->read(ops->context, addr, bytes, size));
    for (i = 0U; i < size; ++i) {
        value = (value << 8) | bytes[i];
    }
    return value;
}

/* Require a real emitted fragment and a trampoline exit even on traps. */
static sparc64_step_result_t native(uint64_t pc, uint32_t insn,
    uint32_t slot, uint64_t target, uint64_t caller_sp)
{
    sparc64_step_result_t result;
    uintptr_t before;
    put(pc, insn);
    put(pc + 4U, slot);
    sparc64_ctx_init(&cpu, pc);
    cpu.r[1] = target;
    cpu.r[2] = 42U;
    cpu.r[3] = 99U;
    cpu.r[SPARC64_SP] = STACK - SPARC64_STACK_BIAS;
    cpu.r[30] = caller_sp;
    before = delay_host_sp();
    result = sparc64_dbt_step_one(&single, &cpu, &guest_mem_ops, &guest);
    assert(delay_host_sp() == before);
    assert(single.arena_published && single.arena_used != 0U);
    assert(cpu.exit_reason == (result.kind == SPARC64_STEP_TRAP ?
        SPARC64_EXIT_UNDEF : SPARC64_EXIT_BRANCH));
    return result;
}

static void dynamic_faults(void)
{
    uint64_t pc = BASE, target = BASE + 0x200U;
    sparc64_step_result_t r;
    r = native(pc, JMPL, DIV | 0x2003U, target, 0U); /* udivx %g2, 3, %g3 */
    assert(r.kind == SPARC64_STEP_CONTINUE && cpu.r[3] == 14U);
    assert(cpu.pc == target && cpu.npc == target + 4U);
    r = native(pc, JMPL, DIV, target + 1U, 0U);
    assert(r.kind == SPARC64_STEP_TRAP && r.cause == SPARC64_TRAP_LOAD_MISALIGNED);
    assert(r.pc == pc && cpu.pc == pc && cpu.npc == pc + 4U && cpu.r[3] == 99U);
    r = native(pc, JMPL, DIV, target, 0U);
    assert(r.kind == SPARC64_STEP_TRAP && r.cause == SPARC64_TRAP_ILLEGAL);
    assert(r.tval == DIV && r.pc == pc + 4U && cpu.pc == r.pc);
    assert(cpu.npc == target && cpu.r[3] == 99U);

    /* An unmapped window fill faults before the delay can run. */
    r = native(pc, RETURN, DIV, target, 0x800000U - SPARC64_STACK_BIAS);
    assert(r.kind == SPARC64_STEP_TRAP && r.cause == SPARC64_TRAP_LOAD_ACCESS);
    assert(r.tval == 0x800000U && r.pc == pc && cpu.pc == pc && cpu.npc == pc + 4U);
    assert(cpu.cwp == 0U && cpu.r[3] == 99U);
    r = native(pc, RETURN, DIV, target, STACK - SPARC64_STACK_BIAS);
    assert(r.kind == SPARC64_STEP_TRAP && r.tval == DIV && cpu.cwp == 7U);
    assert(r.pc == pc + 4U && cpu.pc == r.pc && cpu.npc == target);
    r = native(pc, RETURN, DIV | 0x2003U, target, STACK - SPARC64_STACK_BIAS);
    assert(r.kind == SPARC64_STEP_CONTINUE && cpu.r[3] == 14U && cpu.cwp == 7U);
    assert(cpu.pc == target && cpu.npc == target + 4U);
}

static void signal_resume(void)
{
    uint64_t pc = BASE + 0x300U, target = pc + 0x80U;
    uint64_t frame;
    int code, sig;
    sparc64_step_result_t r;
    uint8_t divisor[8] = { 0U, 0U, 0U, 0U, 0U, 0U, 0U, 3U };
    /* Link aliases the target register. The handler fixes the saved
     * divisor, then rt_sigreturn retries only the interrupted slot. */
    put(pc + 8U, TA);
    put(target, TA);
    r = native(pc, JMPL | (1U << 25), DIV | 4U, target, 0U);
    assert(r.kind == SPARC64_STEP_TRAP && r.pc == pc + 4U);
    assert(cpu.r[1] == pc && cpu.pc == r.pc && cpu.npc == target);
    sig = sparc64_sync_sig_for_trap(r.cause, &code);
    assert(sparc64_sync_sig_install(SPARC64_SIG_FPE, pc + 0x40U, pc + 0x60U) == 0);
    assert(sparc64_sync_sig_deliver(&cpu, ops, sig, code, r.tval) == 0);
    frame = cpu.r[SPARC64_SP] + SPARC64_STACK_BIAS;
    assert(cpu.r[SPARC64_O0] == SPARC64_SIG_FPE && cpu.pc == pc + 0x40U);
    assert(read_be(frame + 0xc0U, 4U) == SPARC64_SIG_FPE);
    assert(read_be(frame + 0xc8U, 4U) == SPARC64_FPE_INTDIV);
    assert(read_be(frame + 0xd0U, 8U) == pc + 4U);
    assert(read_be(frame + 0x1c8U, 8U) == pc + 4U);
    assert(read_be(frame + 0x1d0U, 8U) == target);
    assert(ops->write(ops->context, frame + 0x140U + 4U * 8U, divisor, sizeof divisor));
    cpu.r[SPARC64_G1] = SPARC64__NR_rt_sigreturn;
    (void)sparc64_handle_syscall(&cpu, ops);
    assert(cpu.pc == pc + 4U && cpu.npc == target && cpu.r[4] == 3U);
    r = sparc64_dbt_run(&cpu, &guest_mem_ops, &guest, &blocks);
    assert(r.kind == SPARC64_STEP_SYSCALL && cpu.pc == target && cpu.r[3] == 14U);
}

static sparc64_step_result_t step(enum mode mode)
{
    return mode == STEP ?
        sparc64_dbt_step_one(&single, &cpu, &guest_mem_ops, &guest) :
        sparc64_step(&cpu, &guest_mem_ops, &guest);
}

static void nested(unsigned index, uint32_t outer, uint32_t inner, int fault)
{
    uint64_t p = BASE + 0x400U + index * 0x100U;
    uint64_t a = p + 0x40U, b = p + 0x80U;
    int skip_inner = (outer & ANNUL) != 0U;
    uint64_t stop = skip_inner ? a : b;
    uint64_t marker = ((inner & ANNUL) != 0U || skip_inner) ? 0U : 2U;
    enum mode mode;
    put(p, outer | (uint32_t)((a - p) / 4U));
    put(p + 4U, inner | (uint32_t)((b - p - 4U) / 4U));
    put(p + 8U, 0x82102001U); /* mov 1, %g1 */
    put(a, fault ? DIV : 0x82102002U); /* mov 2, %g1 */
    put(stop, TA);
    for (mode = INTERP; mode <= RUN; mode++) {
        sparc64_step_result_t r;
        sparc64_ctx_init(&cpu, p);
        if (mode == RUN) {
            r = sparc64_dbt_run(&cpu, &guest_mem_ops, &guest, &blocks);
        } else {
            r = step(mode);
            assert(r.kind == SPARC64_STEP_CONTINUE);
            if (!skip_inner) {
                assert(cpu.pc == p + 4U && cpu.npc == a);
                r = step(mode);
            }
            if (!fault) {
                assert(r.kind == SPARC64_STEP_CONTINUE);
                assert(cpu.pc == stop && cpu.npc == stop + 4U);
                r = step(mode);
            }
        }
        if (fault) {
            assert(r.kind == SPARC64_STEP_TRAP && r.pc == a && r.tval == DIV);
            assert(cpu.pc == a && cpu.npc == b && cpu.r[1] == 0U);
        } else {
            assert(r.kind == SPARC64_STEP_SYSCALL);
            assert(cpu.pc == stop && cpu.npc == stop + 4U && cpu.r[1] == marker);
        }
    }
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
    sparc64_sync_sig_reset_all();
    assert(sparc64_dbt_init(&single) == 0 && sparc64_dbt_init(&blocks) == 0);
    dynamic_faults();
    signal_resume();
    puts("R6-S3-01 SPARC64 native delay exits and signal return PASS");
    nested(0U, BA, BA, 0);
    nested(1U, BA, BA | ANNUL, 0);
    nested(2U, BA | ANNUL, BA, 0);
    nested(3U, BA, BA, 1);
    puts("R6-S3-09 SPARC64 nested transfers PASS");
    sparc64_dbt_fini(&single);
    sparc64_dbt_fini(&blocks);
    sparc64_thread_big_unlock();
    sparc64_space_destroy(&guest.space);
    return 0;
}
