/*
 * Run two parties as threads of one process, connected over TCP on the
 * loopback interface. Shared by the authenticated-triple tests and the
 * benchmark.
 */

#ifndef TPC_TESTS_TINYOT_PAIR_H
#define TPC_TESTS_TINYOT_PAIR_H

#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include "net.h"

typedef int (*tinyot_party_fn)(int party, tpc_net_t *net, void *arg);

typedef struct {
    int party;
    int listen_fd;
    uint16_t port;
    tinyot_party_fn fn;
    void *arg;
    int rc;
} tinyot_slot_t;

static void *tinyot_slot_main(void *p)
{
    tinyot_slot_t *s = (tinyot_slot_t *)p;
    tpc_net_t net;
    int ok;
    memset(&net, 0, sizeof(net));
    if (s->party == 0) {
        ok = tpc_net_tcp_accept(&net, s->listen_fd, 0);
    } else {
        ok = tpc_net_tcp_connect(&net, "127.0.0.1", s->port, 1, 0);
    }
    if (ok != 0) {
        s->rc = -100;
        return NULL;
    }
    s->rc = s->fn(s->party, &net, s->arg);
    tpc_net_close(&net);
    return NULL;
}

/*
 * Run fn(0, ., arg0) and fn(1, ., arg1) concurrently. Writes both return
 * values to rc[0..1]. Returns 0 if the pair ran, -1 on setup failure.
 */
static int tinyot_run_pair(tinyot_party_fn fn, void *arg0, void *arg1,
                           int rc[2])
{
    tinyot_slot_t slot[2];
    pthread_t th[2];
    int fd = -1;
    uint16_t port = 0;
    int i;
    if (tpc_net_tcp_listen("127.0.0.1", 0, &fd, &port) != 0) {
        return -1;
    }
    for (i = 0; i < 2; i++) {
        slot[i].party = i;
        slot[i].listen_fd = fd;
        slot[i].port = port;
        slot[i].fn = fn;
        slot[i].arg = i == 0 ? arg0 : arg1;
        slot[i].rc = -1;
        if (pthread_create(&th[i], NULL, tinyot_slot_main, &slot[i]) !=
            0) {
            close(fd);
            return -1;
        }
    }
    for (i = 0; i < 2; i++) {
        pthread_join(th[i], NULL);
        rc[i] = slot[i].rc;
    }
    close(fd);
    return 0;
}

#endif /* TPC_TESTS_TINYOT_PAIR_H */
