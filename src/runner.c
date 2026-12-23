/*
 * In-process driver for both parties of one signing request.
 */

#include "runner.h"

#include <pthread.h>

typedef struct {
    tpc_pair_req_t *r;
    int i;
} arg_t;

static void *party_main(void *v)
{
    arg_t *a = (arg_t *)v;
    tpc_pair_req_t *r = a->r;
    int i = a->i;
    uint64_t t0 = tpc_net_now_ns();
    r->chosen[i] = 0U;
    r->rc[i] =
        tpc_sign(r->P[i], r->net[i], r->msg, r->msglen, r->ctx, r->ctxlen,
                 r->atts[i], r->K, r->sig[i], &r->chosen[i]);
    r->ns[i] = tpc_net_now_ns() - t0;
    if (r->rc[i] == TPC_ABORT) {
        tpc_net_close(r->net[i]);
    }
    return NULL;
}

int tpc_pair_sign(tpc_pair_req_t *r)
{
    pthread_t th;
    arg_t a0 = {r, 0};
    arg_t a1 = {r, 1};
    if (pthread_create(&th, NULL, party_main, &a1) != 0) {
        return -1;
    }
    (void)party_main(&a0);
    if (pthread_join(th, NULL) != 0) {
        return -1;
    }
    return 0;
}
