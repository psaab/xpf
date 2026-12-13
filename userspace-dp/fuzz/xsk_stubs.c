/* Link-time stubs for AF_XDP kernel-socket bridge symbols referenced by
 * `src/xsk_ffi.rs`. Fuzz targets exercise pure-Rust wire parsers, fragment
 * trackers, embedded-ICMP builders, tunnel framers, filters, and NAT rewriters
 * and never open kernel AF_XDP sockets. */

#include <stdint.h>
#include <errno.h>

int bridge_xsk_umem_create(void **u, void *a, uint64_t s, void *f, void *c,
                           uint32_t fs, uint32_t cs, uint32_t frs, uint32_t hr,
                           uint32_t fl) {
    (void)u; (void)a; (void)s; (void)f; (void)c;
    (void)fs; (void)cs; (void)frs; (void)hr; (void)fl;
    return -ENOSYS;
}
int bridge_xsk_umem_delete(void *u) { (void)u; return -ENOSYS; }
int bridge_xsk_umem_fd(const void *u) { (void)u; return -1; }

int bridge_xsk_socket_create_private(void **x, const char *i, uint32_t q,
                                     void *u, void *r, void *t, void *f, void *c,
                                     uint32_t rs, uint32_t ts, uint16_t bf) {
    (void)x; (void)i; (void)q; (void)u; (void)r; (void)t;
    (void)f; (void)c; (void)rs; (void)ts; (void)bf;
    return -ENOSYS;
}
int bridge_xsk_socket_create_shared(void **x, const char *i, uint32_t q,
                                    void *u, void *r, void *t, void *f, void *c,
                                    uint32_t rs, uint32_t ts, uint16_t bf) {
    (void)x; (void)i; (void)q; (void)u; (void)r; (void)t;
    (void)f; (void)c; (void)rs; (void)ts; (void)bf;
    return -ENOSYS;
}
int bridge_xsk_socket_create_shared_owner(void **x, const char *i, uint32_t q,
                                          void *u, void *r, void *t,
                                          uint32_t rs, uint32_t ts, uint16_t bf) {
    (void)x; (void)i; (void)q; (void)u; (void)r; (void)t;
    (void)rs; (void)ts; (void)bf;
    return -ENOSYS;
}
void bridge_xsk_socket_delete(void *x) { (void)x; }
int bridge_xsk_socket_fd(const void *x) { (void)x; return -1; }

int bridge_xsk_libxdp_inhibit_prog_load_flag(void) { return 0; }
void bridge_xsk_capture_socket_create_for_test(int e) { (void)e; }
uint32_t bridge_xsk_captured_libxdp_flags(void) { return 0; }
int bridge_xsk_captured_shared_fill_is_null(void) { return 0; }

uint32_t bridge_xsk_ring_prod_reserve(void *r, uint32_t nb, uint32_t *idx) {
    (void)r; (void)nb; if (idx) *idx = 0; return 0;
}
void bridge_xsk_ring_prod_submit(void *r, uint32_t nb) { (void)r; (void)nb; }
void bridge_xsk_ring_prod_cancel(void *r, uint32_t nb) { (void)r; (void)nb; }
int bridge_xsk_ring_prod_needs_wakeup(const void *r) { (void)r; return 0; }
void bridge_xsk_fill_addr_set(void *f, uint32_t idx, uint64_t addr) {
    (void)f; (void)idx; (void)addr;
}
void bridge_xsk_tx_desc_set(void *t, uint32_t idx, uint64_t addr, uint32_t len, uint32_t opts) {
    (void)t; (void)idx; (void)addr; (void)len; (void)opts;
}

uint32_t bridge_xsk_ring_cons_peek(void *r, uint32_t nb, uint32_t *idx) {
    (void)r; (void)nb; if (idx) *idx = 0; return 0;
}
void bridge_xsk_ring_cons_release(void *r, uint32_t nb) { (void)r; (void)nb; }
void bridge_xsk_ring_cons_cancel(void *r, uint32_t nb) { (void)r; (void)nb; }
void bridge_xsk_rx_desc_get(const void *r, uint32_t idx, uint64_t *a, uint32_t *l, uint32_t *o) {
    (void)r; (void)idx; if (a) *a = 0; if (l) *l = 0; if (o) *o = 0;
}
uint64_t bridge_xsk_comp_addr_get(const void *c, uint32_t idx) { (void)c; (void)idx; return 0; }
uint32_t bridge_xsk_cons_nb_avail(void *r, uint32_t nb) { (void)r; (void)nb; return 0; }
uint32_t bridge_xsk_prod_nb_free(void *r, uint32_t nb) { (void)r; (void)nb; return 0; }
uint32_t bridge_xsk_ring_prod_producer(const void *r) { (void)r; return 0; }
uint32_t bridge_xsk_ring_prod_consumer(const void *r) { (void)r; return 0; }
uint32_t bridge_xsk_ring_cons_producer(const void *r) { (void)r; return 0; }
uint32_t bridge_xsk_ring_cons_consumer(const void *r) { (void)r; return 0; }

int bridge_xsk_get_stats_v2(int fd, uint64_t *a, uint64_t *b, uint64_t *c,
                            uint64_t *d, uint64_t *e, uint64_t *f) {
    (void)fd; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f;
    return -ENOSYS;
}
