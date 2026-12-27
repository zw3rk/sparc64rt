/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exercise the live worker table and host signal backend. The worker
 * consumes the reserved signal synchronously so it controls exactly
 * when it acknowledges the quiescence request.
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "os/backend.h"
#include "os/threads.h"
#include "vm/vm64.h"

enum mode { ACK, NO_ACK, LOST_TARGET };

typedef struct {
    enum mode mode;
    int ready[2];
    int finish[2];
    atomic_bool notified;
    uint64_t resumed_epoch;
} peer_t;

static void send_event(int fd)
{
    assert(write(fd, "x", 1) == 1);
}

static void wait_event(int fd)
{
    char c;
    assert(read(fd, &c, 1) == 1 && c == 'x');
}

static void *worker(void *arg)
{
    peer_t *p = arg;
    sigset_t mask;
#ifdef __APPLE__
    const int kick = SIGUSR2;
#else
    const int kick = SIGRTMIN + 1;
#endif
    assert(sigemptyset(&mask) == 0 && sigaddset(&mask, kick) == 0);
    assert(pthread_sigmask(SIG_BLOCK, &mask, NULL) == 0);
    assert(vm64_worker_register_parked() == 0);
    sparc64_thread_big_lock();
    if (p->mode == LOST_TARGET) {
        /* A real backend lookup failure with the VM slot still live. */
        rt_host_unregister_self();
    }
    send_event(p->ready[1]);
    if (p->mode != LOST_TARGET) {
        int got = 0;
        assert(sigwait(&mask, &got) == 0 && got == kick);
        atomic_store(&p->notified, true);
    }
    if (p->mode == ACK) {
        sparc64_thread_big_unlock();
        sparc64_thread_big_lock();
        p->resumed_epoch = vm64_code_epoch_get();
    } else {
        wait_event(p->finish[0]);
    }
    sparc64_thread_big_unlock();
    vm64_worker_unregister();
    return NULL;
}

static long map_page(void *arg)
{
    return rt_host_map_anon(NULL, rt_host_page_size(), 3, 0, 0, arg);
}

static void exercise(enum mode mode)
{
    peer_t p = { .mode = mode };
    pthread_t thread;
    void *mapping = NULL;
    uint64_t epoch = vm64_code_epoch_get();
    assert(pipe(p.ready) == 0 && pipe(p.finish) == 0);
    assert(pthread_create(&thread, NULL, worker, &p) == 0);
    wait_event(p.ready[0]);
    assert(vm64_worker_live_count() == 2u);
    if (mode == ACK) {
        /* (+) Wait for the peer's actual handoff and hold it across
         * the mapping operation until the new epoch is visible. */
        assert(vm64_stxn_prepare() == 0);
        assert(atomic_load(&p.notified));
        assert(vm64_stxn_host_op(map_page, &mapping) == 0 && mapping);
        assert(vm64_stxn_commit(0, 8192) == 0);
        assert(rt_host_unmap(mapping, rt_host_page_size()) == 0);
    } else {
        /* (-) Lost preemption target. (Regression) A successfully
         * delivered signal alone must not authorize a host operation. */
        assert(vm64_stxn_prepare() < 0);
        assert(vm64_stxn_host_op(map_page, &mapping) < 0 && !mapping);
        assert(vm64_stxn_commit(0, 8192) < 0);
        assert(vm64_code_epoch_get() == epoch);
        if (mode == NO_ACK) {
            int status;
            pid_t child = fork();
            assert(child >= 0);
            if (child == 0) {
                sparc64_ctx_t cpu = { 0 };
                sparc64_threads_note_fork_child(&cpu, NULL);
                _exit(vm64_worker_live_count() == 1u &&
                    vm64_stxn_prepare() == 0 &&
                    vm64_stxn_commit(0, 0) == 0 ? 0 : 1);
            }
            assert(waitpid(child, &status, 0) == child);
            assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        }
        send_event(p.finish[1]);
    }
    assert(pthread_join(thread, NULL) == 0);
    assert(vm64_worker_live_count() == 1u);
    assert(atomic_load(&p.notified) == (mode != LOST_TARGET));
    if (mode == ACK) {
        assert(p.resumed_epoch == epoch + 1);
    }
    assert(vm64_stxn_prepare() == 0);
    vm64_stxn_abort();
    assert(vm64_stxn_host_op(map_page, &mapping) < 0);
    for (unsigned i = 0; i < 2; ++i) {
        assert(close(p.ready[i]) == 0 && close(p.finish[i]) == 0);
    }
}

int main(void)
{
    alarm(15);
    sparc64_threads_fork_init();
    assert(vm64_worker_register() == 0);
    /* (-) A failing host op aborts and releases the transaction. */
    assert(vm64_stxn_prepare() == 0);
    assert(vm64_stxn_host_op(map_page, NULL) < 0);
    assert(vm64_stxn_commit(0, 0) < 0);
    exercise(ACK);
#ifdef __APPLE__
    exercise(LOST_TARGET);
#endif
    exercise(NO_ACK);
    vm64_worker_unregister();
    puts("PASS: quiescence requires acknowledged peers before host operations");
    return 0;
}
