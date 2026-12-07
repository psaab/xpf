/*
 * Shared AF_XDP probe marker, frame matcher, and peer-netns probe generator
 * helpers for the C reproducers (#6898 A10-b5-F1 / #19574 E17-R7-F2).
 *
 * ONE marker definition shared across both C tools, matching `PROBE_MARKER` in
 * `main.rs` byte-for-byte. Both C tools previously forked `ping -I<iface>
 * 10.0.61.1` (self-addressed local traffic that Linux routes via RTN_LOCAL onto
 * loopback, never traversing NIC RX or XDP) and counted every raw RX descriptor
 * unconditionally (so ambient ARP / IPv6 RA traffic produced false PASS).
 *
 * Probes must enter the tested NIC RX queue from an external peer or a distinct
 * peer network namespace (`--peer-netns <ns> --probe-target <ipv4>`). Local-
 * owned targets and same-netns generators are explicitly refused.
 */
#ifndef XSK_REPRO_XSK_PROBE_H
#define XSK_REPRO_XSK_PROBE_H

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <linux/types.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define XSK_PROBE_MARKER       "xsk-test-probe"
#define XSK_PROBE_MARKER_LEN   (sizeof(XSK_PROBE_MARKER) - 1U)
#define XSK_PROBE_DEFAULT_PORT 9999U

struct xsk_probe_cfg {
	const char *peer_netns;
	const char *probe_target;
	uint16_t probe_port;
	int duration_secs;
	struct in_addr target_addr;
	int has_peer_generator;
};

static inline void xsk_probe_cfg_init(struct xsk_probe_cfg *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	cfg->probe_port = XSK_PROBE_DEFAULT_PORT;
	cfg->duration_secs = 3;
}

/* Strict unsigned decimal integer parser within [min_val, max_val].
 * Rejects NULL, empty strings, leading whitespace or signs, trailing junk,
 * overflow (ERANGE), and out-of-range values. Returns 0 on success, -1 on err. */
static inline int xsk_parse_ulong_range(const char *s,
					unsigned long min_val,
					unsigned long max_val,
					unsigned long *out)
{
	char *end = NULL;
	unsigned long val;

	if (!s || !s[0] || !out)
		return -1;
	if (s[0] < '0' || s[0] > '9')
		return -1;
	errno = 0;
	val = strtoul(s, &end, 10);
	if (errno == ERANGE || end == s || !end || *end != '\0')
		return -1;
	if (val < min_val || val > max_val)
		return -1;
	*out = val;
	return 0;
}

/* Substring scan for XSK_PROBE_MARKER across a raw received L2 frame.
 * Header sizes vary (VLAN tags, IPv4 options, IPv4 vs IPv6), so a fixed-offset
 * check would silently drop valid probes on tagged/optioned links. */
static inline int xsk_is_probe_frame(const void *frame, size_t len)
{
	const unsigned char *buf = (const unsigned char *)frame;

	if (!buf || len < XSK_PROBE_MARKER_LEN)
		return 0;
	for (size_t i = 0; i <= len - XSK_PROBE_MARKER_LEN; i++) {
		if (memcmp(buf + i, XSK_PROBE_MARKER, XSK_PROBE_MARKER_LEN) == 0)
			return 1;
	}
	return 0;
}

/* Bounds-checked UMEM descriptor probe match. */
static inline int xsk_umem_desc_is_probe(const void *umem_area,
					 size_t umem_size,
					 __u64 addr, __u32 len)
{
	if (!umem_area || addr > (__u64)umem_size)
		return 0;
	if ((size_t)len > umem_size - (size_t)addr)
		return 0;
	return xsk_is_probe_frame(
		(const unsigned char *)umem_area + (size_t)addr,
		(size_t)len);
}

/* Pure validator: reject unspecified (0.0.0.0), loopback (127.0.0.0/8), and
 * any IPv4 address owned by the sender's network namespace. Addresses are in
 * network byte order. Returns 0 if valid, -1 on refusal (writing reason into
 * errbuf when non-NULL). */
static inline int xsk_validate_probe_target(uint32_t target_be,
					    const uint32_t *local_ips_be,
					    size_t local_count,
					    char *errbuf, size_t errlen)
{
	uint32_t host = ntohl(target_be);

	if (host == 0U) {
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen,
				 "probe target 0.0.0.0 is unspecified");
		return -1;
	}
	if ((host >> 24) == 127U) {
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen,
				 "refusing loopback probe target (127.0.0.0/8 "
				 "never crosses NIC RX/XDP)");
		return -1;
	}
	for (size_t i = 0; i < local_count; i++) {
		if (local_ips_be[i] == target_be) {
			if (errbuf && errlen > 0)
				snprintf(errbuf, errlen,
					 "refusing local-owned probe target "
					 "(Linux routes RTN_LOCAL onto loopback, "
					 "bypassing NIC RX/XDP)");
			return -1;
		}
	}
	return 0;
}

/* Pure validator: reject when the peer netns resolves to the caller's own
 * network namespace (same st_dev + st_ino). */
static inline int xsk_validate_peer_netns_id(dev_t self_dev, ino_t self_ino,
					     dev_t peer_dev, ino_t peer_ino,
					     char *errbuf, size_t errlen)
{
	if (self_dev == peer_dev && self_ino == peer_ino) {
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen,
				 "--peer-netns refers to the current network "
				 "namespace; peer probes must originate from a "
				 "distinct netns");
		return -1;
	}
	return 0;
}

/* Check whether target_be is valid against EVERY IPv4 address in the current
 * netns (unbounded walk over getifaddrs()). */
static inline int xsk_check_target_not_local(uint32_t target_be,
					     char *errbuf, size_t errlen)
{
	struct ifaddrs *ifas = NULL;

	if (xsk_validate_probe_target(target_be, NULL, 0, errbuf, errlen) != 0)
		return -1;

	if (getifaddrs(&ifas) != 0) {
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen, "getifaddrs failed: %s",
				 strerror(errno));
		return -1;
	}
	for (struct ifaddrs *ifa = ifas; ifa != NULL; ifa = ifa->ifa_next) {
		if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
			continue;
		const struct sockaddr_in *sin =
			(const struct sockaddr_in *)ifa->ifa_addr;
		uint32_t addr_be = sin->sin_addr.s_addr;
		if (xsk_validate_probe_target(target_be, &addr_be, 1,
					      errbuf, errlen) != 0) {
			freeifaddrs(ifas);
			return -1;
		}
	}
	freeifaddrs(ifas);
	return 0;
}

/* Validate CLI probe configuration after parsing options. */
static inline int xsk_probe_cfg_finalize(struct xsk_probe_cfg *cfg,
					 char *errbuf, size_t errlen)
{
	if (cfg->duration_secs <= 0 || cfg->duration_secs > 300) {
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen,
				 "--duration-secs must be in 1..300");
		return -1;
	}
	if (cfg->probe_port == 0) {
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen,
				 "--probe-port must be in 1..65535");
		return -1;
	}
	if (cfg->peer_netns &&
	    (!cfg->peer_netns[0] || strncmp(cfg->peer_netns, "--", 2) == 0)) {
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen,
				 "invalid --peer-netns value '%.64s'",
				 cfg->peer_netns);
		return -1;
	}
	if (!cfg->peer_netns && !cfg->probe_target) {
		cfg->has_peer_generator = 0;
		return 0;
	}
	if (!cfg->peer_netns && cfg->probe_target) {
		struct in_addr addr;
		char local_err[192] = "";
		if (inet_pton(AF_INET, cfg->probe_target, &addr) != 1) {
			if (errbuf && errlen > 0)
				snprintf(errbuf, errlen,
					 "invalid IPv4 --probe-target '%.64s'",
					 cfg->probe_target);
			return -1;
		}
		if (xsk_check_target_not_local(addr.s_addr, local_err,
					       sizeof(local_err)) != 0) {
			if (errbuf && errlen > 0)
				snprintf(errbuf, errlen,
					 "%.180s; pass --peer-netns <ns> or inject "
					 "probes from an external peer",
					 local_err);
			return -1;
		}
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen,
				 "refusing local-netns probe generator for %.64s "
				 "without --peer-netns <ns> (local TX does not "
				 "enter tested NIC RX/XDP)",
				 cfg->probe_target);
		return -1;
	}
	if (cfg->peer_netns && !cfg->probe_target) {
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen,
				 "--peer-netns requires --probe-target <ipv4>");
		return -1;
	}
	if (inet_pton(AF_INET, cfg->probe_target, &cfg->target_addr) != 1) {
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen,
				 "invalid IPv4 --probe-target '%.64s'",
				 cfg->probe_target);
		return -1;
	}
	/* Reject 0.0.0.0 and 127.0.0.0/8 upfront before touching netns. */
	if (xsk_validate_probe_target(cfg->target_addr.s_addr, NULL, 0,
				      errbuf, errlen) != 0)
		return -1;
	cfg->has_peer_generator = 1;
	return 0;
}

/* Open the peer netns fd and verify via fstat() on the open fd that it is
 * distinct from /proc/self/ns/net (no stat->open TOCTOU). */
static inline int xsk_open_distinct_peer_netns(const char *peer_netns,
					       char *errbuf, size_t errlen)
{
	char path[256];
	struct stat self_st, peer_st;
	int fd;

	if (!peer_netns || !peer_netns[0] || strncmp(peer_netns, "--", 2) == 0) {
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen, "invalid --peer-netns");
		return -1;
	}
	if (peer_netns[0] == '/') {
		if (snprintf(path, sizeof(path), "%s", peer_netns) >= (int)sizeof(path)) {
			if (errbuf && errlen > 0)
				snprintf(errbuf, errlen, "peer netns path too long");
			return -1;
		}
	} else {
		if (snprintf(path, sizeof(path), "/var/run/netns/%s",
			     peer_netns) >= (int)sizeof(path)) {
			if (errbuf && errlen > 0)
				snprintf(errbuf, errlen, "peer netns name too long");
			return -1;
		}
	}
	if (stat("/proc/self/ns/net", &self_st) != 0) {
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen, "stat /proc/self/ns/net failed: %s",
				 strerror(errno));
		return -1;
	}
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen, "open peer netns '%.128s' failed: %.80s",
				 path, strerror(errno));
		return -1;
	}
	if (fstat(fd, &peer_st) != 0) {
		int saved = errno;
		close(fd);
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen, "fstat peer netns '%.128s' failed: %.80s",
				 path, strerror(saved));
		return -1;
	}
	if (xsk_validate_peer_netns_id(self_st.st_dev, self_st.st_ino,
				       peer_st.st_dev, peer_st.st_ino,
				       errbuf, errlen) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static inline void xsk_waitpid_eintr(pid_t pid, int *status)
{
	while (waitpid(pid, status, 0) < 0 && errno == EINTR) {
		/* retry interrupted waitpid */
	}
}

static inline void xsk_write_all_eintr(int fd, const char *buf, size_t len)
{
	size_t off = 0;

	while (off < len) {
		ssize_t n = write(fd, buf + off, len - off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			break;
		off += (size_t)n;
	}
}

/*
 * Spawn a child process inside cfg->peer_netns that validates target_addr is
 * NOT owned locally in the peer netns and then sends UDP frames carrying
 * XSK_PROBE_MARKER to target_addr:probe_port every 25ms.
 *
 * Uses PR_SET_PDEATHSIG(SIGKILL) + parent-pid check so the child cannot be
 * orphaned if the parent dies unexpectedly, and uses an explicit pipe ready
 * handshake ('R' on ready, 'E'<msg> on error) with EINTR-safe read/waitpid.
 *
 * Returns:
 *   >0 : child PID (caller must stop via xsk_stop_peer_probe_generator)
 *    0 : no generator requested (external peer mode)
 *   -1 : validation or startup error (message written to errbuf)
 *
 * Preserves #4906 HC-001: fork() failures never return -1 into kill().
 */
static inline pid_t xsk_start_peer_probe_generator(const struct xsk_probe_cfg *cfg,
						   char *errbuf, size_t errlen)
{
	int ns_fd, pfd[2];
	pid_t parent_pid, pid;

	if (!cfg->has_peer_generator)
		return 0;

	ns_fd = xsk_open_distinct_peer_netns(cfg->peer_netns, errbuf, errlen);
	if (ns_fd < 0)
		return -1;

	if (pipe(pfd) != 0) {
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen, "pipe failed: %s", strerror(errno));
		close(ns_fd);
		return -1;
	}

	parent_pid = getpid();
	pid = fork();
	if (pid < 0) {
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen, "fork (peer probe generator) failed: %s",
				 strerror(errno));
		close(ns_fd);
		close(pfd[0]);
		close(pfd[1]);
		return -1;
	}

	if (pid == 0) {
		char child_err[256] = "";
		char msg[257] = "";

		if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0)
			_exit(1);
		if (getppid() != parent_pid)
			_exit(1);

		close(pfd[0]);
		if (setns(ns_fd, CLONE_NEWNET) != 0) {
			snprintf(msg, sizeof(msg),
				 "Esetns(%.128s) failed: %.80s",
				 cfg->peer_netns, strerror(errno));
			xsk_write_all_eintr(pfd[1], msg, strlen(msg));
			close(pfd[1]);
			close(ns_fd);
			_exit(1);
		}
		close(ns_fd);
		if (xsk_check_target_not_local(cfg->target_addr.s_addr,
					       child_err,
					       sizeof(child_err)) != 0) {
			snprintf(msg, sizeof(msg), "E%.250s", child_err);
			xsk_write_all_eintr(pfd[1], msg, strlen(msg));
			close(pfd[1]);
			_exit(1);
		}
		int sfd = socket(AF_INET, SOCK_DGRAM, 0);
		if (sfd < 0) {
			snprintf(msg, sizeof(msg),
				 "Epeer UDP socket failed: %.180s",
				 strerror(errno));
			xsk_write_all_eintr(pfd[1], msg, strlen(msg));
			close(pfd[1]);
			_exit(1);
		}
		/* Explicit ready byte before closing the handshake pipe. */
		xsk_write_all_eintr(pfd[1], "R", 1);
		close(pfd[1]);

		struct sockaddr_in dst;
		memset(&dst, 0, sizeof(dst));
		dst.sin_family = AF_INET;
		dst.sin_port = htons(cfg->probe_port);
		dst.sin_addr = cfg->target_addr;

		for (;;) {
			if (sendto(sfd, XSK_PROBE_MARKER, XSK_PROBE_MARKER_LEN,
				   MSG_DONTWAIT,
				   (const struct sockaddr *)&dst, sizeof(dst)) < 0) {
				/* transient link-down send errors are expected */
			}
			usleep(25000);
		}
	}

	/* Parent: EINTR-safe read until EOF/full; fail closed unless exact 'R'. */
	close(ns_fd);
	close(pfd[1]);
	char buf[256];
	size_t total = 0;
	int read_err = 0;
	while (total < sizeof(buf) - 1) {
		ssize_t n = read(pfd[0], buf + total, sizeof(buf) - 1 - total);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			read_err = errno;
			break;
		}
		if (n == 0)
			break;
		total += (size_t)n;
	}
	close(pfd[0]);
	buf[total] = '\0';

	if (read_err == 0 && total == 1 && buf[0] == 'R')
		return pid;

	if (errbuf && errlen > 0) {
		if (total > 1 && buf[0] == 'E')
			snprintf(errbuf, errlen, "%s", buf + 1);
		else if (read_err != 0)
			snprintf(errbuf, errlen,
				 "peer probe handshake read failed: %s",
				 strerror(read_err));
		else
			snprintf(errbuf, errlen,
				 "peer probe generator exited before ready handshake");
	}
	kill(pid, SIGKILL);
	xsk_waitpid_eintr(pid, NULL);
	return -1;
}

static inline void xsk_stop_peer_probe_generator(pid_t child)
{
	/* #4906 HC-001: only signal a real child (never child <= 0). */
	if (child > 0) {
		kill(child, SIGKILL);
		xsk_waitpid_eintr(child, NULL);
	}
}

#endif /* XSK_REPRO_XSK_PROBE_H */
