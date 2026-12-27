/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 * Sample the caller's AArch64 SP without a compiler-generated prologue.
 */
    .text
    .p2align 2
#ifdef __APPLE__
    .globl _delay_host_sp
_delay_host_sp:
#else
    .globl delay_host_sp
delay_host_sp:
#endif
    mov x0, sp
    ret
