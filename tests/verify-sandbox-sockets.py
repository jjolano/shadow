"""Exercise restricted-loopback socket admission with host socket doubles.

Covers connect/sendto/sendmsg denial, app-owned bind/listen/accept endpoints,
SO_REUSEPORT registration, multiple listeners, IPv4/IPv6 wildcard and loopback
matching, internal-caller pass-through, stale-fd pruning, connectx/
disconnectx/close, connected datagram remote-endpoint tracking via
sendto/recvfrom/sendmsg/recvmsg, and the shared helpers used by the raw syscall
dispatch.
"""

import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_common import anchor, brace_body


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/ShadowCore.dylib/hooks/Universal/sandbox.x"
source = SOURCE.read_text()
SYSCALL = ROOT / "src/ShadowCore.dylib/hooks/Universal/syscall.x"
syscall_source = SYSCALL.read_text()
RAW_DEF = ROOT / "src/ShadowCore.dylib/hooks/Universal/RawSyscalls.def"
raw_def = RAW_DEF.read_text()

port_restricted = brace_body(
    source, "static BOOL shdw_connect_port_restricted(")
classify_endpoint = brace_body(
    source, "static BOOL shdw_socket_classify_endpoint(")
bound_endpoint = brace_body(
    source, "static BOOL shdw_socket_bound_endpoint(")
fd_type = brace_body(source, "static BOOL shdw_socket_fd_type(")
remote_endpoint = brace_body(
    source, "static BOOL shdw_socket_remote_endpoint(")
note_fd = brace_body(
    source, "static void shdw_socket_owned_note_fd(")
matches = brace_body(
    source, "static BOOL shdw_socket_owned_matches(")
connect_denied = brace_body(source, "BOOL shdw_socket_connect_denied(")
connectx_denied = brace_body(source, "BOOL shdw_socket_connectx_denied(")
note_accept = brace_body(source, "void shdw_socket_note_accept(")
note_remote = brace_body(source, "void shdw_socket_note_remote(")
note_bind = brace_body(source, "void shdw_socket_note_bind(")
note_listen = brace_body(source, "void shdw_socket_note_listen(")
note_clear = brace_body(source, "static void shdw_socket_owned_clear_fd(")
note_disconnect = brace_body(source, "void shdw_socket_note_disconnect(")
note_close = brace_body(source, "void shdw_socket_note_close(")
note_setsockopt = brace_body(source, "void shdw_socket_note_setsockopt(")
connect = brace_body(source, "static int replaced_connect(")
connectx = brace_body(source, "static int replaced_connectx(")
disconnectx = brace_body(source, "static int replaced_disconnectx(")
accept_hook = brace_body(source, "static int replaced_accept(")
close_hook = brace_body(source, "static int replaced_close(")
bind = brace_body(source, "static int replaced_bind(")
listen = brace_body(source, "static int replaced_listen(")
setsockopt = brace_body(source, "static int replaced_setsockopt(")
sendto_hook = brace_body(source, "static ssize_t replaced_sendto(")
recvfrom_hook = brace_body(source, "static ssize_t replaced_recvfrom(")
sendmsg_hook = brace_body(source, "static ssize_t replaced_sendmsg(")
recvmsg_hook = brace_body(source, "static ssize_t replaced_recvmsg(")
install = brace_body(source, "void shdw_universal_sandbox(")

assert anchor(connect_denied, "shdw_socket_owned_matches(sockfd, AF_INET") < \
       anchor(connect_denied, "IN6_IS_ADDR_LOOPBACK"), \
    "IPv4 ownership check must precede IPv6 branch"
assert "shdw_socket_owned_matches(sockfd, AF_INET6" in connect_denied
assert "endpoints->sae_dstaddr" in connectx_denied and \
       "endpoints->sae_dstaddrlen" in connectx_denied, \
    "connectx policy must read the destination endpoint pointer and length"
assert anchor(connect, "shdw_socket_connect_denied") < \
       anchor(connect, 'shdw_detector_detected("connect")'), \
    "connect denial must consult app-owned endpoints before firing detector"
assert "original_connectx(" in connectx and \
       "shdw_socket_connectx_denied(sockfd, endpoints)" in connectx and \
       "isCallerExternal()" in connectx and \
       anchor(connectx, "shdw_socket_connectx_denied") < \
       anchor(connectx, 'shdw_detector_detected("connect")'), \
    "libc connectx hook must apply the shared endpoint policy"
assert "original_disconnectx(" in disconnectx and \
       "shdw_socket_note_disconnect(sockfd)" in disconnectx and \
       "isCallerExternal()" in disconnectx and \
       "if(external && result == 0)" in disconnectx, \
    "libc disconnectx hook must clear tracking on external success"
assert "original_accept(" in accept_hook and \
       "shdw_socket_note_accept(result)" in accept_hook and \
       "isCallerExternal()" in accept_hook and \
       "if(external && result >= 0)" in accept_hook, \
    "libc accept hook must track external accepted sockets"
assert "shdw_socket_owned_note_fd(sockfd, YES, YES)" in note_accept, \
    "accepted stream sockets must be tracked as server-side endpoints"
assert "original_close(" in close_hook and \
       "shdw_socket_note_close(fd)" in close_hook and \
       "isCallerExternal()" in close_hook and \
       "if(external && result == 0)" in close_hook, \
    "libc close hook must clear tracking on external success"
assert "pthread_mutex_lock(&shdw_socket_owned_lock)" in note_clear and \
       "shdw_socket_owned[i].used = NO" in note_clear and \
       "errno = saved_errno" in note_clear, \
    "endpoint clear must be locked and preserve errno"
assert "shdw_socket_owned_clear_fd(sockfd)" in note_disconnect and \
       "shdw_socket_owned_clear_fd(sockfd)" in note_close, \
    "disconnectx and close must clear tracked endpoints"
assert "SO_TYPE" in fd_type
assert "bound_type != connect_type" in matches and \
       "!shdw_socket_owned[i].listening" in matches, \
    "owned endpoints must match socket type and require a listener"
assert "shdw_socket_owned_note_fd(sockfd, YES, YES)" in note_listen and \
       "shdw_socket_owned_note_fd(sockfd, NO, YES)" in note_bind and \
       "shdw_socket_owned_note_fd(sockfd, NO, NO)" in note_setsockopt, \
    "bind/listen must set listen state and setsockopt must preserve it"
assert "SO_REUSEPORT" in note_setsockopt, \
    "setsockopt SO_REUSEPORT must refresh app-owned endpoint coverage"
assert "original_bind(" in bind and "shdw_socket_note_bind(" in bind
assert "original_listen(" in listen and "shdw_socket_note_listen(" in listen
assert "original_setsockopt(" in setsockopt and \
       "shdw_socket_note_setsockopt(" in setsockopt
for symbol, helper in (("bind", "shdw_socket_note_bind"),
                       ("listen", "shdw_socket_note_listen"),
                       ("setsockopt", "shdw_socket_note_setsockopt")):
    assert helper in source
assert "getpeername(" in remote_endpoint and \
       "SOCK_DGRAM" in remote_endpoint and \
       "shdw_socket_classify_endpoint(&storage, length, NO, fd" in remote_endpoint, \
    "remote endpoint tracking must restrict itself to connected datagram peers"
assert "shdw_socket_remote_endpoint(" in note_fd and \
       "shdw_socket_remote_endpoint(" in matches, \
    "endpoint admission must include connected datagram remote peers"
assert "original_sendto(" in sendto_hook and \
       "shdw_socket_connect_denied(sockfd, dest_addr, dest_len)" in sendto_hook and \
       "shdw_socket_note_remote(sockfd)" in sendto_hook and \
       "isCallerExternal()" in sendto_hook and \
       anchor(sendto_hook, "shdw_socket_connect_denied") < \
       anchor(sendto_hook, 'shdw_detector_detected("connect")'), \
    "libc sendto hook must apply the shared endpoint policy before sending"
assert "original_recvfrom(" in recvfrom_hook and \
       "shdw_socket_note_remote(sockfd)" in recvfrom_hook and \
       "isCallerExternal()" in recvfrom_hook and \
       "if(external && result >= 0)" in recvfrom_hook, \
    "libc recvfrom hook must track connected datagram remote peers on success"
assert "original_sendmsg(" in sendmsg_hook and \
       "shdw_socket_connect_denied(sockfd, msg->msg_name," in sendmsg_hook and \
       "msg->msg_namelen" in sendmsg_hook and \
       "shdw_socket_note_remote(sockfd)" in sendmsg_hook and \
       "isCallerExternal()" in sendmsg_hook and \
       anchor(sendmsg_hook, "shdw_socket_connect_denied") < \
       anchor(sendmsg_hook, 'shdw_detector_detected("connect")'), \
    "libc sendmsg hook must apply the shared endpoint policy before sending"
assert "original_recvmsg(" in recvmsg_hook and \
       "shdw_socket_note_remote(sockfd)" in recvmsg_hook and \
       "isCallerExternal()" in recvmsg_hook and \
       "if(external && result >= 0)" in recvmsg_hook and \
       "msg_name" not in recvmsg_hook, \
    "libc recvmsg hook must track connected datagram peers without adopting output addresses"

# Raw syscall surface: registry rows, forwarding shapes, and dispatch
# pre-check/after-success hooks all share the same helpers as the libc lane.
for number, fwd in (("SYS_connect", "SOCKADDR"),
                    ("SYS_connect_nocancel", "SOCKADDR"),
                    ("SYS_connectx", "CONNECTX"),
                    ("SYS_disconnectx", "DISCONNECTX"),
                    ("SYS_accept", "ACCEPT"),
                    ("SYS_accept_nocancel", "ACCEPT"),
                    ("SYS_close", "CLOSE"),
                    ("SYS_close_nocancel", "CLOSE"),
                    ("SYS_bind", "SOCKADDR"),
                    ("SYS_listen", "SOCKLISTEN"),
                    ("SYS_setsockopt", "SETSOCKOPT"),
                    ("SYS_sendto", "SENDTO"),
                    ("SYS_sendto_nocancel", "SENDTO"),
                    ("SYS_recvfrom", "RECVFROM"),
                    ("SYS_recvfrom_nocancel", "RECVFROM"),
                    ("SYS_sendmsg", "SENDMSG"),
                    ("SYS_sendmsg_nocancel", "SENDMSG"),
                    ("SYS_recvmsg", "RECVMSG"),
                    ("SYS_recvmsg_nocancel", "RECVMSG")):
    anchor(raw_def, f"SHADW_RAWSYSCALL({number}, SOCKET, {fwd}, 0, 0)")
for shape in ("SHDW_FWD_3(SOCKADDR, int, const struct sockaddr *, socklen_t)",
              "SHDW_FWD_2(SOCKLISTEN, int, int)",
              "SHDW_FWD_3(DISCONNECTX, int, sae_associd_t, sae_connid_t)",
              "SHDW_FWD_3(ACCEPT, int, struct sockaddr *, socklen_t *)",
              "SHDW_FWD_5(SETSOCKOPT, int, int, int, const void *, socklen_t)",
              "SHDW_FWD_6(SENDTO, int, const void *, size_t, int, const struct sockaddr *, socklen_t)",
              "SHDW_FWD_6(RECVFROM, int, void *, size_t, int, struct sockaddr *, socklen_t *)",
              "SHDW_FWD_3(SENDMSG, int, const struct msghdr *, int)",
              "SHDW_FWD_3(RECVMSG, int, struct msghdr *, int)"):
    anchor(syscall_source, shape)
close_fwd = brace_body(syscall_source, "static long shdw_fwd_CLOSE(")
assert "va_arg(args, intptr_t)" in close_fwd and \
       "original_syscall(number, (int) a1)" in close_fwd, \
    "raw close forwarder must pass the fd as int"
connectx_fwd = brace_body(syscall_source, "static long shdw_fwd_CONNECTX(")
for assignment in ("intptr_t a1 =", "intptr_t a2 =", "intptr_t a3 =",
                   "intptr_t a4 =", "intptr_t a5 =", "intptr_t a6 =",
                   "intptr_t a7 =", "intptr_t a8 ="):
    assert assignment in connectx_fwd
for cast in ("(const sa_endpoints_t *) a2", "(sae_associd_t) a3",
             "(unsigned int) a4", "(const struct iovec *) a5",
             "(unsigned int) a6", "(size_t *) a7", "(sae_connid_t *) a8"):
    assert cast in connectx_fwd, f"connectx forwarder missing {cast}"
dispatch = brace_body(syscall_source, "static long shdw_syscall_dispatch(")
pre = anchor(dispatch, "case SHADW_RAW_CAT_SOCKET:")
deny = anchor(dispatch, "shdw_socket_connect_denied(fd, addr, addrlen)", pre)
detect = anchor(dispatch, 'shdw_detector_detected("connect")', deny)
refuse = anchor(dispatch, "errno = ECONNREFUSED", detect)
forward = anchor(dispatch, "result = shdw_syscall_forward(number, args)", pre)
pre_slice = dispatch[pre:forward]
assert deny < detect < refuse < forward, \
    "raw socket connect denial must run before forwarding"
assert "number == SYS_connect || number == SYS_connect_nocancel" in pre_slice, \
    "raw connect denial must cover SYS_connect_nocancel too"
connectx_deny = anchor(
    dispatch, "shdw_socket_connectx_denied(fd, endpoints)", pre)
assert "number == SYS_connectx" in pre_slice and \
       "const sa_endpoints_t* endpoints" in pre_slice and \
       connectx_deny < detect < forward, \
    "raw connectx denial must read endpoints and run before forwarding"
assert "number == SYS_disconnectx" in pre_slice and \
       "// sae_associd_t" in pre_slice and \
       "// sae_connid_t" in pre_slice, \
    "raw disconnectx must consume associd/connid and capture the fd"
assert "number == SYS_accept ||" in pre_slice and \
       "number == SYS_accept_nocancel" in pre_slice and \
       "va_arg(inspect, struct sockaddr *)" in pre_slice and \
       "va_arg(inspect, socklen_t *)" in pre_slice, \
    "raw accept must consume addr/addrlen arguments"
assert "number == SYS_close ||" in pre_slice and \
       "number == SYS_close_nocancel" in pre_slice, \
    "raw close must capture its fd"
sendto_deny = anchor(
    dispatch, "shdw_socket_connect_denied(fd, dest, destlen)", pre)
assert "number == SYS_sendto ||" in pre_slice and \
       "number == SYS_sendto_nocancel" in pre_slice and \
       "const struct sockaddr* dest" in pre_slice and \
       "sk_fd = fd;" in pre_slice and \
       sendto_deny < detect < forward, \
    "raw sendto must check an explicit restricted destination before forwarding"
assert "number == SYS_recvfrom ||" in pre_slice and \
       "number == SYS_recvfrom_nocancel" in pre_slice and \
       "va_arg(inspect, socklen_t *)" in pre_slice, \
    "raw recvfrom must consume its output addr/addrlen arguments"
sendmsg_deny = anchor(dispatch, "msg->msg_name, msg->msg_namelen", pre)
assert "number == SYS_sendmsg ||" in pre_slice and \
       "number == SYS_sendmsg_nocancel" in pre_slice and \
       "const struct msghdr* msg" in pre_slice and \
       sendmsg_deny < detect < forward, \
    "raw sendmsg must check msg_name restricted destination before forwarding"
assert "number == SYS_recvmsg ||" in pre_slice and \
       "number == SYS_recvmsg_nocancel" in pre_slice and \
       "va_arg(inspect, struct msghdr *)" in pre_slice, \
    "raw recvmsg must consume its msghdr and flags arguments"
assert "sk_fd = fd;" in pre_slice and \
       "sk_level = (int) va_arg(inspect, intptr_t);" in pre_slice and \
       "sk_option = (int) va_arg(inspect, intptr_t);" in pre_slice and \
       "sk_optval = va_arg(inspect, const void *);" in pre_slice and \
       "sk_optlen = (socklen_t) va_arg(inspect, intptr_t);" in pre_slice, \
    "raw bind/listen/setsockopt arguments must be captured for after-success tracking"
after = anchor(dispatch, "case SHADW_RAW_CAT_SOCKET:", forward)
post_slice = dispatch[after:]
assert "if(result == 0)" in post_slice and \
       "shdw_socket_note_bind(sk_fd)" in post_slice and \
       "shdw_socket_note_listen(sk_fd)" in post_slice and \
       "shdw_socket_note_disconnect(sk_fd)" in post_slice and \
       "shdw_socket_note_accept((int) result)" in post_slice and \
       "shdw_socket_note_close(sk_fd)" in post_slice and \
       "shdw_socket_note_setsockopt(" in post_slice, \
    "raw socket hooks must update owned endpoints after success"
assert "(number == SYS_accept || number == SYS_accept_nocancel)" in post_slice and \
       "result >= 0" in post_slice, \
    "raw accept must track the returned fd"
assert "shdw_socket_note_remote(sk_fd)" in post_slice and \
       "number == SYS_sendto" in post_slice and \
       "number == SYS_sendto_nocancel" in post_slice and \
       "number == SYS_recvfrom" in post_slice and \
       "number == SYS_recvfrom_nocancel" in post_slice and \
       "number == SYS_sendmsg" in post_slice and \
       "number == SYS_sendmsg_nocancel" in post_slice and \
       "number == SYS_recvmsg" in post_slice and \
       "number == SYS_recvmsg_nocancel" in post_slice, \
    "raw sendto/recvfrom/sendmsg/recvmsg must track connected datagram remote peers on success"
for symbol in ("accept", "close", "connect", "connectx", "disconnectx", "bind",
               "listen", "setsockopt", "sendto", "recvfrom", "sendmsg",
               "recvmsg"):
    assert f"hookFunction:sym_{symbol}" in install
    assert f'hookRebindSymbol:@"{symbol}"' in install
    assert f'SHDWRebindClassicBindSlots("{symbol}",' in install
policy_start = anchor(
    source, "static const shdw_sym_policy_entry_t shdw_sandbox_sym_policy_table[]")
policy = source[policy_start:anchor(source, "};", policy_start)]
for symbol in ("accept", "close", "connect", "connectx", "disconnectx", "bind",
               "listen", "setsockopt", "sendto", "recvfrom", "sendmsg",
               "recvmsg"):
    assert f'{{ "{symbol}",' in policy, \
        f"dlsym policy must expose {symbol} replacement"

PRELUDE = r"""
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>

typedef int BOOL;
#define YES 1
#define NO 0

#ifndef SO_REUSEPORT
#define SO_REUSEPORT 15
#endif
#ifndef SO_TYPE
#define SO_TYPE 3
#endif
#ifndef __APPLE__
typedef __uint32_t sae_associd_t;
typedef __uint32_t sae_connid_t;
typedef struct sa_endpoints {
    unsigned int sae_srcif;
    const struct sockaddr *sae_srcaddr;
    socklen_t sae_srcaddrlen;
    const struct sockaddr *sae_dstaddr;
    socklen_t sae_dstaddrlen;
} sa_endpoints_t;
#endif

static int replaced_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
static int replaced_connectx(int sockfd, const sa_endpoints_t *endpoints,
                             sae_associd_t associd, unsigned int flags,
                             const struct iovec *iov, unsigned int iovcnt,
                             size_t *lenp, sae_connid_t *connid);
static int replaced_disconnectx(int sockfd, sae_associd_t associd,
                                sae_connid_t connid);
static int replaced_accept(int sockfd, struct sockaddr *addr,
                           socklen_t *addrlen);
static int replaced_close(int fd);
static int replaced_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
static int replaced_listen(int sockfd, int backlog);
static int replaced_setsockopt(int sockfd, int level, int option_name,
                               const void *option_value, socklen_t option_len);
static ssize_t replaced_sendto(int sockfd, const void *buffer, size_t length,
                               int flags, const struct sockaddr *dest_addr,
                               socklen_t dest_len);
static ssize_t replaced_recvfrom(int sockfd, void *buffer, size_t length,
                                 int flags, struct sockaddr *src_addr,
                                 socklen_t *src_len);
static ssize_t replaced_sendmsg(int sockfd, const struct msghdr *msg,
                                int flags);
static ssize_t replaced_recvmsg(int sockfd, struct msghdr *msg, int flags);

#define SHDW_SOCKET_OWNED_MAX 32
typedef struct {
    BOOL used;
    BOOL listening;
    int fd;
} shdw_socket_owned_t;

static shdw_socket_owned_t shdw_socket_owned[SHDW_SOCKET_OWNED_MAX];
static pthread_mutex_t shdw_socket_owned_lock = PTHREAD_MUTEX_INITIALIZER;

static int (*original_connect)(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
static int (*original_connectx)(int sockfd, const sa_endpoints_t *endpoints,
                                sae_associd_t associd, unsigned int flags,
                                const struct iovec *iov, unsigned int iovcnt,
                                size_t *lenp, sae_connid_t *connid);
static int (*original_disconnectx)(int sockfd, sae_associd_t associd,
                                   sae_connid_t connid);
static int (*original_accept)(int sockfd, struct sockaddr *addr,
                              socklen_t *addrlen);
static int (*original_close)(int fd);
static int (*original_bind)(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
static int (*original_listen)(int sockfd, int backlog);
static int (*original_setsockopt)(int sockfd, int level, int option_name,
                                  const void *option_value, socklen_t option_len);
static ssize_t (*original_sendto)(int sockfd, const void *buffer,
                                  size_t length, int flags,
                                  const struct sockaddr *dest_addr,
                                  socklen_t dest_len);
static ssize_t (*original_recvfrom)(int sockfd, void *buffer, size_t length,
                                    int flags, struct sockaddr *src_addr,
                                    socklen_t *src_len);
static ssize_t (*original_sendmsg)(int sockfd, const struct msghdr *msg,
                                   int flags);
static ssize_t (*original_recvmsg)(int sockfd, struct msghdr *msg, int flags);

static BOOL g_external = YES;
static int g_detector_calls = 0;
static int g_connect_calls = 0;
static int g_connectx_calls = 0;
static sae_associd_t g_connectx_associd = 0;
static unsigned int g_connectx_flags = 0;
static unsigned int g_connectx_iovcnt = 0;
static sae_connid_t g_connectx_connid = 0;
static int g_disconnectx_calls = 0;
static sae_associd_t g_disconnectx_associd = 0;
static sae_connid_t g_disconnectx_connid = 0;
static int g_disconnectx_result = 0;
static int g_accept_calls = 0;
static int g_accept_result = 5;
static int g_close_calls = 0;
static int g_close_result = 0;
static int g_sendto_calls = 0;
static ssize_t g_sendto_result = 1;
static unsigned char g_sendto_byte = 0;
static size_t g_sendto_length = 0;
static int g_sendto_flags = 0;
static uint16_t g_sendto_dest_port = 0;
static int g_recvfrom_calls = 0;
static ssize_t g_recvfrom_result = 1;
static int g_sendmsg_calls = 0;
static ssize_t g_sendmsg_result = 1;
static int g_sendmsg_flags = 0;
static uint16_t g_sendmsg_dest_port = 0;
static int g_recvmsg_calls = 0;
static ssize_t g_recvmsg_result = 1;
static int g_recvmsg_flags = 0;

static void shdw_detector_detected(const char *reason) {
    (void)reason;
    g_detector_calls++;
}

static BOOL isCallerExternal(void) {
    return g_external;
}

#define TEST_FDS 16
static struct sockaddr_storage g_fd_addr[TEST_FDS];
static socklen_t g_fd_len[TEST_FDS];
static BOOL g_fd_valid[TEST_FDS];
static int g_fd_type[TEST_FDS];
static int g_fd_v6only[TEST_FDS];
static struct sockaddr_storage g_fd_peer[TEST_FDS];
static socklen_t g_fd_peer_len[TEST_FDS];
static BOOL g_fd_peer_valid[TEST_FDS];
static int g_bind_result = 0;
static int g_listen_result = 0;
static int g_setsockopt_result = 0;
static int g_connect_result = 0;

static int shdw_test_getsockname(int fd, struct sockaddr *addr,
                                 socklen_t *addrlen);
static int shdw_test_getsockopt(int fd, int level, int option_name,
                                void *option_value, socklen_t *option_len);
static int shdw_test_getpeername(int fd, struct sockaddr *addr,
                                 socklen_t *addrlen);

static int test_original_bind(int fd, const struct sockaddr *addr,
                              socklen_t addrlen) {
    if(g_bind_result != 0) {
        return g_bind_result;
    }
    assert(fd >= 0 && fd < TEST_FDS && addr && addrlen <= sizeof(struct sockaddr_storage));
    memset(&g_fd_addr[fd], 0, sizeof(g_fd_addr[fd]));
    memcpy(&g_fd_addr[fd], addr, addrlen);
    g_fd_len[fd] = addrlen;
    g_fd_valid[fd] = YES;
    return 0;
}

static int test_original_listen(int fd, int backlog) {
    (void)fd;
    (void)backlog;
    return g_listen_result;
}

static int test_original_setsockopt(int fd, int level, int option_name,
                                    const void *option_value,
                                    socklen_t option_len) {
    (void)fd;
    (void)level;
    (void)option_name;
    (void)option_value;
    (void)option_len;
    return g_setsockopt_result;
}

static ssize_t test_original_sendto(int fd, const void *buffer, size_t length,
                                    int flags, const struct sockaddr *dest_addr,
                                    socklen_t dest_len) {
    (void)fd;
    (void)dest_len;
    g_sendto_calls++;
    g_sendto_length = length;
    g_sendto_flags = flags;
    g_sendto_byte = (buffer && length) ? *(const unsigned char *)buffer : 0;
    g_sendto_dest_port = 0;
    if(dest_addr && dest_addr->sa_family == AF_INET) {
        g_sendto_dest_port =
            ntohs(((const struct sockaddr_in *)dest_addr)->sin_port);
    }
    return g_sendto_result;
}

static ssize_t test_original_recvfrom(int fd, void *buffer, size_t length,
                                      int flags, struct sockaddr *src_addr,
                                      socklen_t *src_len) {
    (void)buffer;
    (void)length;
    (void)flags;
    g_recvfrom_calls++;
    if(src_addr && src_len && fd >= 0 && fd < TEST_FDS &&
       g_fd_peer_valid[fd]) {
        socklen_t capacity = *src_len;
        socklen_t copy = g_fd_peer_len[fd] < capacity ? g_fd_peer_len[fd]
                                                       : capacity;
        memset(src_addr, 0, capacity);
        memcpy(src_addr, &g_fd_peer[fd], copy);
        *src_len = g_fd_peer_len[fd];
    }
    return g_recvfrom_result;
}

static ssize_t test_original_sendmsg(int fd, const struct msghdr *msg,
                                     int flags) {
    (void)fd;
    g_sendmsg_calls++;
    g_sendmsg_flags = flags;
    g_sendmsg_dest_port = 0;
    if(msg && msg->msg_name &&
       msg->msg_namelen >= (socklen_t)sizeof(struct sockaddr_in)) {
        const struct sockaddr *addr = (const struct sockaddr *)msg->msg_name;
        if(addr->sa_family == AF_INET) {
            g_sendmsg_dest_port =
                ntohs(((const struct sockaddr_in *)addr)->sin_port);
        }
    }
    return g_sendmsg_result;
}

static ssize_t test_original_recvmsg(int fd, struct msghdr *msg, int flags) {
    (void)fd;
    (void)msg;
    g_recvmsg_calls++;
    g_recvmsg_flags = flags;
    return g_recvmsg_result;
}

static int test_original_connect(int fd, const struct sockaddr *addr,
                                 socklen_t addrlen) {
    (void)fd;
    (void)addr;
    (void)addrlen;
    g_connect_calls++;
    return g_connect_result;
}

static int test_original_accept(int fd, struct sockaddr *addr,
                                socklen_t *addrlen) {
    (void)fd;
    (void)addr;
    (void)addrlen;
    g_accept_calls++;
    if(g_accept_result >= 0) {
        struct sockaddr_in local;
        memset(&local, 0, sizeof(local));
        local.sin_family = AF_INET;
        local.sin_port = htons(27042);
        local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        memset(&g_fd_addr[g_accept_result], 0, sizeof(g_fd_addr[0]));
        memcpy(&g_fd_addr[g_accept_result], &local, sizeof(local));
        g_fd_len[g_accept_result] = sizeof(local);
        g_fd_valid[g_accept_result] = YES;
        g_fd_type[g_accept_result] = SOCK_STREAM;
    }
    return g_accept_result;
}

static int test_original_close(int fd) {
    (void)fd;
    g_close_calls++;
    return g_close_result;
}

static int test_original_disconnectx(int fd, sae_associd_t associd,
                                     sae_connid_t connid) {
    (void)fd;
    g_disconnectx_calls++;
    g_disconnectx_associd = associd;
    g_disconnectx_connid = connid;
    return g_disconnectx_result;
}

static int test_original_connectx(int fd, const sa_endpoints_t *endpoints,
                                  sae_associd_t associd, unsigned int flags,
                                  const struct iovec *iov,
                                  unsigned int iovcnt, size_t *lenp,
                                  sae_connid_t *connid) {
    (void)fd;
    (void)endpoints;
    (void)iov;
    (void)lenp;
    g_connectx_calls++;
    g_connectx_associd = associd;
    g_connectx_flags = flags;
    g_connectx_iovcnt = iovcnt;
    if(connid) {
        g_connectx_connid = *connid;
    }
    return g_connect_result;
}

static int shdw_test_getsockname(int fd, struct sockaddr *addr,
                                 socklen_t *addrlen) {
    if(fd < 0 || fd >= TEST_FDS || !g_fd_valid[fd] || !addr || !addrlen) {
        errno = EBADF;
        return -1;
    }
    socklen_t capacity = *addrlen;
    socklen_t copy = g_fd_len[fd] < capacity ? g_fd_len[fd] : capacity;
    memset(addr, 0, capacity);
    memcpy(addr, &g_fd_addr[fd], copy);
    *addrlen = g_fd_len[fd];
    return 0;
}

static int shdw_test_getpeername(int fd, struct sockaddr *addr,
                                 socklen_t *addrlen) {
    if(fd < 0 || fd >= TEST_FDS || !g_fd_peer_valid[fd] || !addr ||
       !addrlen) {
        errno = ENOTCONN;
        return -1;
    }
    socklen_t capacity = *addrlen;
    socklen_t copy = g_fd_peer_len[fd] < capacity ? g_fd_peer_len[fd]
                                                   : capacity;
    memset(addr, 0, capacity);
    memcpy(addr, &g_fd_peer[fd], copy);
    *addrlen = g_fd_peer_len[fd];
    return 0;
}

static int shdw_test_getsockopt(int fd, int level, int option_name,
                                void *option_value, socklen_t *option_len) {
    if(fd < 0 || fd >= TEST_FDS || !option_value || !option_len) {
        errno = EBADF;
        return -1;
    }
    if(level == SOL_SOCKET && option_name == SO_TYPE &&
       *option_len >= (socklen_t) sizeof(int)) {
        if(g_fd_type[fd] < 0) {
            errno = ENOTSOCK;
            return -1;
        }
        int value = g_fd_type[fd];
        memcpy(option_value, &value, sizeof(value));
        *option_len = sizeof(value);
        return 0;
    }
    if(level == IPPROTO_IPV6 && option_name == IPV6_V6ONLY &&
       g_fd_valid[fd] && *option_len >= (socklen_t) sizeof(int)) {
        int value = g_fd_v6only[fd];
        memcpy(option_value, &value, sizeof(value));
        *option_len = sizeof(value);
        return 0;
    }
    errno = ENOPROTOOPT;
    return -1;
}

#define getsockname shdw_test_getsockname
#define getsockopt shdw_test_getsockopt
#define getpeername shdw_test_getpeername

static void reset_state(void) {
    pthread_mutex_lock(&shdw_socket_owned_lock);
    memset(shdw_socket_owned, 0, sizeof(shdw_socket_owned));
    pthread_mutex_unlock(&shdw_socket_owned_lock);
    memset(g_fd_addr, 0, sizeof(g_fd_addr));
    memset(g_fd_len, 0, sizeof(g_fd_len));
    memset(g_fd_valid, 0, sizeof(g_fd_valid));
    memset(g_fd_v6only, 0, sizeof(g_fd_v6only));
    memset(g_fd_peer, 0, sizeof(g_fd_peer));
    memset(g_fd_peer_len, 0, sizeof(g_fd_peer_len));
    memset(g_fd_peer_valid, 0, sizeof(g_fd_peer_valid));
    for(int i = 0; i < TEST_FDS; i++) {
        g_fd_type[i] = -1;
    }
    g_fd_type[3] = SOCK_STREAM;
    g_external = YES;
    g_detector_calls = 0;
    g_connect_calls = 0;
    g_connectx_calls = 0;
    g_connectx_associd = 0;
    g_connectx_flags = 0;
    g_connectx_iovcnt = 0;
    g_connectx_connid = 0;
    g_disconnectx_calls = 0;
    g_disconnectx_associd = 0;
    g_disconnectx_connid = 0;
    g_disconnectx_result = 0;
    g_accept_calls = 0;
    g_accept_result = 5;
    g_close_calls = 0;
    g_close_result = 0;
    g_sendto_calls = 0;
    g_sendto_result = 1;
    g_sendto_byte = 0;
    g_sendto_length = 0;
    g_sendto_flags = 0;
    g_sendto_dest_port = 0;
    g_recvfrom_calls = 0;
    g_recvfrom_result = 1;
    g_sendmsg_calls = 0;
    g_sendmsg_result = 1;
    g_sendmsg_flags = 0;
    g_sendmsg_dest_port = 0;
    g_recvmsg_calls = 0;
    g_recvmsg_result = 1;
    g_recvmsg_flags = 0;
    g_bind_result = 0;
    g_listen_result = 0;
    g_setsockopt_result = 0;
    g_connect_result = 0;
    errno = 0;
}

static struct sockaddr_in v4_addr(uint32_t host_addr, uint16_t port) {
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr.s_addr = htonl(host_addr);
    return sin;
}

static void set_peer_v4(int fd, uint32_t host_addr, uint16_t port) {
    struct sockaddr_in sin = v4_addr(host_addr, port);
    memset(&g_fd_peer[fd], 0, sizeof(g_fd_peer[0]));
    memcpy(&g_fd_peer[fd], &sin, sizeof(sin));
    g_fd_peer_len[fd] = sizeof(sin);
    g_fd_peer_valid[fd] = YES;
}

static struct sockaddr_in6 v6_addr(const uint8_t bytes[16], uint16_t port) {
    struct sockaddr_in6 sin6;
    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = htons(port);
    memcpy(&sin6.sin6_addr, bytes, 16);
    return sin6;
}

static int connect_v4(uint16_t port) {
    struct sockaddr_in sin = v4_addr(INADDR_LOOPBACK, port);
    errno = 0;
    return replaced_connect(3, (const struct sockaddr *)&sin, sizeof(sin));
}

static int connect_v6(uint16_t port) {
    static const uint8_t loopback[16] = {0, 0, 0, 0, 0, 0, 0, 0,
                                         0, 0, 0, 0, 0, 0, 0, 1};
    struct sockaddr_in6 sin6 = v6_addr(loopback, port);
    errno = 0;
    return replaced_connect(3, (const struct sockaddr *)&sin6, sizeof(sin6));
}

static void bind_v4(int fd, uint32_t host_addr, uint16_t port) {
    if(g_fd_type[fd] < 0) {
        g_fd_type[fd] = SOCK_STREAM;
    }
    struct sockaddr_in sin = v4_addr(host_addr, port);
    assert(replaced_bind(fd, (const struct sockaddr *)&sin, sizeof(sin)) == 0);
}

static void bind_v6(int fd, const uint8_t bytes[16], uint16_t port) {
    if(g_fd_type[fd] < 0) {
        g_fd_type[fd] = SOCK_STREAM;
    }
    struct sockaddr_in6 sin6 = v6_addr(bytes, port);
    assert(replaced_bind(fd, (const struct sockaddr *)&sin6, sizeof(sin6)) == 0);
}

static void listen_fd(int fd) {
    assert(replaced_listen(fd, 16) == 0);
}

static void set_sockopt_reuseport(int fd) {
    int one = 1;
    assert(replaced_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one,
                               (socklen_t)sizeof(one)) == 0);
}

static const uint8_t kAnyV6[16] = {0};
static const uint8_t kLoopbackV6[16] = {0, 0, 0, 0, 0, 0, 0, 0,
                                        0, 0, 0, 0, 0, 0, 0, 1};

static void test_denies_unowned_loopback(void) {
    reset_state();
    assert(connect_v4(27042) == -1);
    assert(errno == ECONNREFUSED);
    assert(g_detector_calls == 1);
    assert(g_connect_calls == 0);

    assert(connect_v6(27042) == -1);
    assert(errno == ECONNREFUSED);
    assert(g_detector_calls == 2);
    assert(g_connect_calls == 0);
}

static void test_bind_registers_app_owned_endpoint(void) {
    reset_state();
    bind_v4(4, INADDR_LOOPBACK, 27042);
    listen_fd(4);
    assert(connect_v4(27042) == 0);
    assert(g_connect_calls == 1);
    assert(g_detector_calls == 0);
}

static void test_listen_registers_prebound_endpoint(void) {
    reset_state();
    struct sockaddr_in sin = v4_addr(INADDR_LOOPBACK, 27042);
    memcpy(&g_fd_addr[5], &sin, sizeof(sin));
    g_fd_len[5] = sizeof(sin);
    g_fd_valid[5] = YES;
    g_fd_type[5] = SOCK_STREAM;
    assert(replaced_listen(5, 16) == 0);
    assert(connect_v4(27042) == 0);
    assert(g_connect_calls == 1);
    assert(g_detector_calls == 0);
}

static void test_reuseport_multiple_listeners_and_pruning(void) {
    reset_state();
    set_sockopt_reuseport(6);
    set_sockopt_reuseport(7);
    bind_v4(6, INADDR_LOOPBACK, 27043);
    listen_fd(6);
    bind_v4(7, INADDR_LOOPBACK, 27043);
    listen_fd(7);
    assert(connect_v4(27043) == 0);
    assert(g_detector_calls == 0);

    g_fd_valid[6] = NO;
    assert(connect_v4(27043) == 0);
    assert(g_detector_calls == 0);

    g_fd_valid[7] = NO;
    assert(connect_v4(27043) == -1);
    assert(errno == ECONNREFUSED);
    assert(g_detector_calls == 1);

    reset_state();
    struct sockaddr_in sin = v4_addr(INADDR_LOOPBACK, 4444);
    memcpy(&g_fd_addr[8], &sin, sizeof(sin));
    g_fd_len[8] = sizeof(sin);
    g_fd_valid[8] = YES;
    g_fd_type[8] = SOCK_STREAM;
    listen_fd(8);
    set_sockopt_reuseport(8);
    assert(connect_v4(4444) == 0);
    assert(g_detector_calls == 0);
}

static void test_listener_matching_rules(void) {
    reset_state();
    bind_v4(4, INADDR_ANY, 1234);
    listen_fd(4);
    assert(connect_v4(1234) == 0);

    reset_state();
    bind_v4(4, 0xC0A80102U, 1234);
    listen_fd(4);
    assert(connect_v4(1234) == -1);
    assert(g_detector_calls == 1);

    reset_state();
    bind_v4(4, INADDR_LOOPBACK, 8080);
    listen_fd(4);
    assert(connect_v4(27042) == -1);
    assert(g_detector_calls == 1);

    reset_state();
    bind_v6(4, kLoopbackV6, 27043);
    listen_fd(4);
    assert(connect_v6(27043) == 0);
    assert(connect_v4(27043) == -1);
    assert(g_detector_calls == 1);

    reset_state();
    bind_v6(4, kAnyV6, 4444);
    listen_fd(4);
    assert(connect_v4(4444) == 0);
    assert(connect_v6(4444) == 0);
    assert(g_detector_calls == 0);

    reset_state();
    g_fd_v6only[4] = 1;
    bind_v6(4, kAnyV6, 1337);
    listen_fd(4);
    assert(connect_v4(1337) == -1);
    assert(connect_v6(1337) == 0);
    assert(g_detector_calls == 1);
}

static void test_udp_bind_does_not_authorize_tcp_connect(void) {
    reset_state();
    g_fd_type[4] = SOCK_DGRAM;
    bind_v4(4, INADDR_LOOPBACK, 27042);
    assert(connect_v4(27042) == -1);
    assert(errno == ECONNREFUSED);
    assert(g_detector_calls == 1);
    assert(g_connect_calls == 0);

    g_fd_type[3] = SOCK_DGRAM;
    assert(connect_v4(27042) == 0);
    assert(g_connect_calls == 1);
    assert(g_detector_calls == 1);
}

static void test_tcp_bind_requires_listen(void) {
    reset_state();
    bind_v4(4, INADDR_LOOPBACK, 27042);
    assert(connect_v4(27042) == -1);
    assert(errno == ECONNREFUSED);
    assert(g_detector_calls == 1);
    assert(g_connect_calls == 0);

    listen_fd(4);
    assert(connect_v4(27042) == 0);
    assert(g_connect_calls == 1);
    assert(g_detector_calls == 1);
}

static void test_tcp_listener_does_not_authorize_udp_connect(void) {
    reset_state();
    bind_v4(4, INADDR_LOOPBACK, 27042);
    listen_fd(4);
    g_fd_type[3] = SOCK_DGRAM;
    assert(connect_v4(27042) == -1);
    assert(errno == ECONNREFUSED);
    assert(g_detector_calls == 1);
    assert(g_connect_calls == 0);
}

static void test_internal_and_stale_reuse(void) {
    reset_state();
    g_external = NO;
    bind_v4(4, INADDR_LOOPBACK, 2222);
    g_external = YES;
    assert(connect_v4(2222) == -1);
    assert(g_detector_calls == 1);

    reset_state();
    bind_v4(4, INADDR_LOOPBACK, 2222);
    listen_fd(4);
    assert(connect_v4(2222) == 0);
    struct sockaddr_in other = v4_addr(INADDR_LOOPBACK, 8080);
    memcpy(&g_fd_addr[4], &other, sizeof(other));
    g_fd_len[4] = sizeof(other);
    g_fd_valid[4] = YES;
    assert(connect_v4(2222) == -1);
    assert(g_detector_calls == 1);

    reset_state();
    g_bind_result = -1;
    errno = EADDRINUSE;
    struct sockaddr_in sin = v4_addr(INADDR_LOOPBACK, 2222);
    assert(replaced_bind(4, (const struct sockaddr *)&sin, sizeof(sin)) == -1);
    assert(errno == EADDRINUSE);
    g_connect_calls = 0;
    g_detector_calls = 0;
    errno = 0;
    assert(connect_v4(2222) == -1);
    assert(g_detector_calls == 1);

    reset_state();
    set_sockopt_reuseport(4);
    assert(connect_v4(4444) == -1);
    assert(g_detector_calls == 1);
}
"""

TESTS = r"""
static void test_connectx_policy(void) {
    reset_state();
    struct sockaddr_in dst = v4_addr(INADDR_LOOPBACK, 27042);
    sa_endpoints_t endpoints;
    memset(&endpoints, 0, sizeof(endpoints));
    endpoints.sae_dstaddr = (const struct sockaddr *)&dst;
    endpoints.sae_dstaddrlen = (socklen_t)sizeof(dst);
    struct iovec iov;
    memset(&iov, 0, sizeof(iov));
    iov.iov_base = &dst;
    iov.iov_len = sizeof(dst);
    size_t len = 0;
    sae_connid_t connid = 0;

    assert(replaced_connectx(3, &endpoints, 7, 0x11u, &iov, 1, &len,
                             &connid) == -1);
    assert(errno == ECONNREFUSED);
    assert(g_detector_calls == 1);
    assert(g_connectx_calls == 0);

    reset_state();
    bind_v4(4, INADDR_LOOPBACK, 27042);
    listen_fd(4);
    connid = 9;
    assert(replaced_connectx(3, &endpoints, 7, 0x11u, &iov, 1, &len,
                             &connid) == 0);
    assert(g_detector_calls == 0);
    assert(g_connectx_calls == 1);
    assert(g_connectx_associd == 7);
    assert(g_connectx_flags == 0x11u);
    assert(g_connectx_iovcnt == 1);
    assert(g_connectx_connid == 9);

    reset_state();
    sa_endpoints_t empty;
    memset(&empty, 0, sizeof(empty));
    assert(replaced_connectx(3, &empty, 0, 0, NULL, 0, NULL, NULL) == 0);
    assert(g_connectx_calls == 1);
    assert(g_detector_calls == 0);

    reset_state();
    g_external = NO;
    assert(replaced_connectx(3, &endpoints, 0, 0, NULL, 0, NULL, NULL) == 0);
    assert(g_connectx_calls == 1);
    assert(g_detector_calls == 0);
}

static void test_accept_policy(void) {
    reset_state();
    assert(replaced_accept(3, NULL, NULL) == 5);
    assert(g_accept_calls == 1);
    assert(connect_v4(27042) == 0);
    assert(g_detector_calls == 0);

    reset_state();
    g_accept_result = -1;
    assert(replaced_accept(3, NULL, NULL) == -1);
    assert(g_accept_calls == 1);
    assert(connect_v4(27042) == -1);
    assert(errno == ECONNREFUSED);
    assert(g_detector_calls == 1);

    reset_state();
    g_external = NO;
    assert(replaced_accept(3, NULL, NULL) == 5);
    assert(g_accept_calls == 1);
    g_external = YES;
    assert(connect_v4(27042) == -1);
    assert(g_detector_calls == 1);
}

static void test_close_policy(void) {
    reset_state();
    bind_v4(4, INADDR_LOOPBACK, 27042);
    listen_fd(4);
    assert(connect_v4(27042) == 0);
    assert(replaced_close(4) == 0);
    assert(g_close_calls == 1);
    assert(connect_v4(27042) == -1);
    assert(errno == ECONNREFUSED);
    assert(g_detector_calls == 1);

    reset_state();
    bind_v4(4, INADDR_LOOPBACK, 27042);
    listen_fd(4);
    g_close_result = -1;
    assert(replaced_close(4) == -1);
    assert(connect_v4(27042) == 0);
    assert(g_detector_calls == 0);

    reset_state();
    bind_v4(4, INADDR_LOOPBACK, 27042);
    listen_fd(4);
    g_external = NO;
    assert(replaced_close(4) == 0);
    g_external = YES;
    assert(connect_v4(27042) == 0);
    assert(g_detector_calls == 0);
}

static void test_sendto_policy(void) {
    reset_state();
    g_fd_type[3] = SOCK_DGRAM;
    unsigned char byte = 0x5a;
    struct sockaddr_in dst = v4_addr(INADDR_LOOPBACK, 27042);
    assert(replaced_sendto(3, &byte, 1, 0x40,
                           (const struct sockaddr *)&dst, sizeof(dst)) == -1);
    assert(errno == ECONNREFUSED);
    assert(g_detector_calls == 1);
    assert(g_sendto_calls == 0);

    reset_state();
    g_fd_type[3] = SOCK_DGRAM;
    g_fd_type[4] = SOCK_DGRAM;
    bind_v4(4, INADDR_LOOPBACK, 4444);
    struct sockaddr_in owned = v4_addr(INADDR_LOOPBACK, 4444);
    assert(replaced_sendto(3, &byte, 1, 0x40,
                           (const struct sockaddr *)&owned,
                           sizeof(owned)) == 1);
    assert(g_sendto_calls == 1);
    assert(g_sendto_byte == 0x5a);
    assert(g_sendto_length == 1);
    assert(g_sendto_flags == 0x40);
    assert(g_sendto_dest_port == 4444);
    assert(g_detector_calls == 0);

    reset_state();
    g_fd_type[4] = SOCK_DGRAM;
    bind_v4(4, INADDR_LOOPBACK, 4444);
    set_peer_v4(4, INADDR_LOOPBACK, 27042);
    assert(replaced_sendto(4, NULL, 0, 0, NULL, 0) == 1);
    g_fd_type[3] = SOCK_DGRAM;
    assert(connect_v4(4444) == 0);
    assert(connect_v4(27042) == 0);
    assert(g_detector_calls == 0);

    reset_state();
    g_fd_type[5] = SOCK_DGRAM;
    set_peer_v4(5, INADDR_LOOPBACK, 4444);
    assert(replaced_sendto(5, NULL, 0, 0, NULL, 0) == 1);
    assert(g_sendto_calls == 1);
    g_fd_type[3] = SOCK_DGRAM;
    assert(connect_v4(4444) == 0);
    assert(g_connect_calls == 1);
    assert(g_detector_calls == 0);
    g_fd_peer_valid[5] = NO;
    assert(connect_v4(4444) == -1);
    assert(errno == ECONNREFUSED);
    assert(g_detector_calls == 1);

    reset_state();
    g_external = NO;
    g_fd_type[5] = SOCK_DGRAM;
    set_peer_v4(5, INADDR_LOOPBACK, 27042);
    assert(replaced_sendto(5, NULL, 0, 0, NULL, 0) == 1);
    assert(g_sendto_calls == 1);
    assert(g_detector_calls == 0);
    g_external = YES;
    g_fd_type[3] = SOCK_DGRAM;
    assert(connect_v4(27042) == -1);
    assert(g_detector_calls == 1);
}

static void test_recvfrom_policy(void) {
    reset_state();
    unsigned char byte = 0;
    g_fd_type[5] = SOCK_DGRAM;
    set_peer_v4(5, INADDR_LOOPBACK, 27042);
    g_recvfrom_result = 4;
    struct sockaddr_in src;
    socklen_t src_len = sizeof(src);
    memset(&src, 0, sizeof(src));
    assert(replaced_recvfrom(5, &byte, 1, 0x20, (struct sockaddr *)&src,
                             &src_len) == 4);
    assert(g_recvfrom_calls == 1);
    assert(src.sin_port == htons(27042));
    g_fd_type[3] = SOCK_DGRAM;
    assert(connect_v4(27042) == 0);
    assert(g_connect_calls == 1);
    assert(g_detector_calls == 0);

    reset_state();
    g_fd_type[5] = SOCK_DGRAM;
    assert(replaced_recvfrom(5, &byte, 1, 0, NULL, NULL) == 1);
    assert(g_recvfrom_calls == 1);
    g_fd_type[3] = SOCK_DGRAM;
    assert(connect_v4(27042) == -1);
    assert(errno == ECONNREFUSED);
    assert(g_detector_calls == 1);

    reset_state();
    g_fd_type[5] = SOCK_DGRAM;
    set_peer_v4(5, INADDR_LOOPBACK, 27042);
    g_recvfrom_result = -1;
    errno = EAGAIN;
    assert(replaced_recvfrom(5, &byte, 1, 0, NULL, NULL) == -1);
    assert(errno == EAGAIN);
    assert(g_recvfrom_calls == 1);
    g_fd_type[3] = SOCK_DGRAM;
    assert(connect_v4(27042) == -1);
    assert(g_detector_calls == 1);

    reset_state();
    g_external = NO;
    g_fd_type[5] = SOCK_DGRAM;
    set_peer_v4(5, INADDR_LOOPBACK, 27042);
    assert(replaced_recvfrom(5, &byte, 1, 0, NULL, NULL) == 1);
    g_external = YES;
    g_fd_type[3] = SOCK_DGRAM;
    assert(connect_v4(27042) == -1);
    assert(g_detector_calls == 1);
}

static void test_sendmsg_policy(void) {
    reset_state();
    g_fd_type[3] = SOCK_DGRAM;
    struct sockaddr_in dst = v4_addr(INADDR_LOOPBACK, 27042);
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &dst;
    msg.msg_namelen = (socklen_t)sizeof(dst);
    assert(replaced_sendmsg(3, &msg, 0x40) == -1);
    assert(errno == ECONNREFUSED);
    assert(g_detector_calls == 1);
    assert(g_sendmsg_calls == 0);

    reset_state();
    g_fd_type[3] = SOCK_DGRAM;
    g_fd_type[4] = SOCK_DGRAM;
    bind_v4(4, INADDR_LOOPBACK, 4444);
    struct sockaddr_in owned = v4_addr(INADDR_LOOPBACK, 4444);
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &owned;
    msg.msg_namelen = (socklen_t)sizeof(owned);
    assert(replaced_sendmsg(3, &msg, 0x40) == 1);
    assert(g_sendmsg_calls == 1);
    assert(g_sendmsg_flags == 0x40);
    assert(g_sendmsg_dest_port == 4444);
    assert(g_detector_calls == 0);

    reset_state();
    g_fd_type[4] = SOCK_DGRAM;
    set_peer_v4(4, INADDR_LOOPBACK, 27042);
    memset(&msg, 0, sizeof(msg));
    assert(replaced_sendmsg(4, &msg, 0) == 1);
    assert(g_sendmsg_calls == 1);
    g_fd_type[3] = SOCK_DGRAM;
    assert(connect_v4(27042) == 0);
    assert(g_detector_calls == 0);

    reset_state();
    g_fd_type[3] = SOCK_DGRAM;
    assert(replaced_sendmsg(3, NULL, 0) == 1);
    assert(g_sendmsg_calls == 1);
    assert(g_detector_calls == 0);

    reset_state();
    g_fd_type[5] = SOCK_DGRAM;
    set_peer_v4(5, INADDR_LOOPBACK, 27042);
    g_sendmsg_result = -1;
    errno = EAGAIN;
    memset(&msg, 0, sizeof(msg));
    assert(replaced_sendmsg(5, &msg, 0) == -1);
    assert(errno == EAGAIN);
    assert(g_sendmsg_calls == 1);
    g_fd_type[3] = SOCK_DGRAM;
    assert(connect_v4(27042) == -1);
    assert(g_detector_calls == 1);

    reset_state();
    g_external = NO;
    g_fd_type[3] = SOCK_DGRAM;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &dst;
    msg.msg_namelen = (socklen_t)sizeof(dst);
    assert(replaced_sendmsg(3, &msg, 0) == 1);
    assert(g_sendmsg_calls == 1);
    assert(g_detector_calls == 0);
}

static void test_recvmsg_policy(void) {
    reset_state();
    g_fd_type[5] = SOCK_DGRAM;
    set_peer_v4(5, INADDR_LOOPBACK, 27042);
    g_recvmsg_result = 4;
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    assert(replaced_recvmsg(5, &msg, 0x20) == 4);
    assert(g_recvmsg_calls == 1);
    assert(g_recvmsg_flags == 0x20);
    g_fd_type[3] = SOCK_DGRAM;
    assert(connect_v4(27042) == 0);
    assert(g_connect_calls == 1);
    assert(g_detector_calls == 0);

    reset_state();
    g_fd_type[5] = SOCK_DGRAM;
    struct sockaddr_in src = v4_addr(INADDR_LOOPBACK, 27042);
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &src;
    msg.msg_namelen = (socklen_t)sizeof(src);
    assert(replaced_recvmsg(5, &msg, 0) == 1);
    g_fd_type[3] = SOCK_DGRAM;
    assert(connect_v4(27042) == -1);
    assert(errno == ECONNREFUSED);
    assert(g_detector_calls == 1);

    reset_state();
    g_fd_type[5] = SOCK_DGRAM;
    set_peer_v4(5, INADDR_LOOPBACK, 27042);
    g_recvmsg_result = -1;
    errno = EAGAIN;
    memset(&msg, 0, sizeof(msg));
    assert(replaced_recvmsg(5, &msg, 0) == -1);
    assert(errno == EAGAIN);
    g_fd_type[3] = SOCK_DGRAM;
    assert(connect_v4(27042) == -1);
    assert(g_detector_calls == 1);

    reset_state();
    g_external = NO;
    g_fd_type[5] = SOCK_DGRAM;
    set_peer_v4(5, INADDR_LOOPBACK, 27042);
    memset(&msg, 0, sizeof(msg));
    assert(replaced_recvmsg(5, &msg, 0) == 1);
    g_external = YES;
    g_fd_type[3] = SOCK_DGRAM;
    assert(connect_v4(27042) == -1);
    assert(g_detector_calls == 1);
}

static void test_disconnectx_policy(void) {
    reset_state();
    bind_v4(4, INADDR_LOOPBACK, 27042);
    listen_fd(4);
    assert(connect_v4(27042) == 0);
    assert(replaced_disconnectx(4, 1, 2) == 0);
    assert(g_disconnectx_calls == 1);
    assert(g_disconnectx_associd == 1);
    assert(g_disconnectx_connid == 2);
    assert(connect_v4(27042) == -1);
    assert(errno == ECONNREFUSED);
    assert(g_detector_calls == 1);

    reset_state();
    bind_v4(4, INADDR_LOOPBACK, 27042);
    listen_fd(4);
    g_disconnectx_result = -1;
    assert(replaced_disconnectx(4, 0, 0) == -1);
    assert(connect_v4(27042) == 0);
    assert(g_detector_calls == 0);

    reset_state();
    bind_v4(4, INADDR_LOOPBACK, 27042);
    listen_fd(4);
    g_external = NO;
    assert(replaced_disconnectx(4, 0, 0) == 0);
    g_external = YES;
    assert(connect_v4(27042) == 0);
    assert(g_detector_calls == 0);
}

static void test_shared_raw_helpers(void) {
    reset_state();
    g_fd_type[4] = SOCK_STREAM;
    struct sockaddr_in sin = v4_addr(INADDR_LOOPBACK, 27042);
    assert(test_original_bind(4, (const struct sockaddr *)&sin,
                              sizeof(sin)) == 0);
    errno = EAGAIN;
    shdw_socket_note_bind(4);
    assert(shdw_socket_connect_denied(3, (const struct sockaddr *)&sin,
                                      sizeof(sin)) == YES);
    assert(errno == EAGAIN);
    shdw_socket_note_listen(4);
    assert(shdw_socket_connect_denied(3, (const struct sockaddr *)&sin,
                                      sizeof(sin)) == NO);
    assert(errno == EAGAIN);

    reset_state();
    g_fd_type[4] = SOCK_STREAM;
    assert(test_original_bind(4, (const struct sockaddr *)&sin,
                              sizeof(sin)) == 0);
    shdw_socket_note_bind(4);
    shdw_socket_note_listen(4);
    int one = 1;
    shdw_socket_note_setsockopt(4, SOL_SOCKET, SO_REUSEPORT, &one,
                                (socklen_t)sizeof(one));
    assert(shdw_socket_connect_denied(3, (const struct sockaddr *)&sin,
                                      sizeof(sin)) == NO);
    shdw_socket_note_setsockopt(4, SOL_SOCKET, SO_REUSEPORT, &one, 0);
    assert(shdw_socket_connect_denied(3, (const struct sockaddr *)&sin,
                                      sizeof(sin)) == NO);

    sa_endpoints_t endpoints = {0};
    endpoints.sae_dstaddr = (const struct sockaddr *)&sin;
    endpoints.sae_dstaddrlen = (socklen_t)sizeof(sin);
    assert(shdw_socket_connectx_denied(3, &endpoints) == NO);
    assert(shdw_socket_connectx_denied(3, NULL) == NO);

    reset_state();
    errno = EAGAIN;
    assert(shdw_socket_connectx_denied(3, &endpoints) == YES);
    assert(errno == EAGAIN);

    reset_state();
    bind_v4(4, INADDR_LOOPBACK, 27042);
    listen_fd(4);
    assert(shdw_socket_connect_denied(3, (const struct sockaddr *)&sin,
                                      sizeof(sin)) == NO);
    errno = EAGAIN;
    shdw_socket_note_disconnect(4);
    assert(errno == EAGAIN);
    assert(shdw_socket_connect_denied(3, (const struct sockaddr *)&sin,
                                      sizeof(sin)) == YES);

    reset_state();
    bind_v4(4, INADDR_LOOPBACK, 27042);
    listen_fd(4);
    assert(shdw_socket_connect_denied(3, (const struct sockaddr *)&sin,
                                      sizeof(sin)) == NO);
    errno = EAGAIN;
    shdw_socket_note_close(4);
    assert(errno == EAGAIN);
    assert(shdw_socket_connect_denied(3, (const struct sockaddr *)&sin,
                                      sizeof(sin)) == YES);

    reset_state();
    g_fd_type[5] = SOCK_DGRAM;
    set_peer_v4(5, INADDR_LOOPBACK, 27042);
    errno = EAGAIN;
    shdw_socket_note_remote(5);
    assert(errno == EAGAIN);
    g_fd_type[3] = SOCK_DGRAM;
    assert(shdw_socket_connect_denied(3, (const struct sockaddr *)&sin,
                                      sizeof(sin)) == NO);
}

int main(void) {
    original_connect = test_original_connect;
    original_connectx = test_original_connectx;
    original_disconnectx = test_original_disconnectx;
    original_accept = test_original_accept;
    original_close = test_original_close;
    original_bind = test_original_bind;
    original_listen = test_original_listen;
    original_setsockopt = test_original_setsockopt;
    original_sendto = test_original_sendto;
    original_recvfrom = test_original_recvfrom;
    original_sendmsg = test_original_sendmsg;
    original_recvmsg = test_original_recvmsg;

    test_denies_unowned_loopback();
    test_bind_registers_app_owned_endpoint();
    test_listen_registers_prebound_endpoint();
    test_reuseport_multiple_listeners_and_pruning();
    test_listener_matching_rules();
    test_udp_bind_does_not_authorize_tcp_connect();
    test_tcp_bind_requires_listen();
    test_tcp_listener_does_not_authorize_udp_connect();
    test_internal_and_stale_reuse();
    test_connectx_policy();
    test_disconnectx_policy();
    test_accept_policy();
    test_close_policy();
    test_sendto_policy();
    test_recvfrom_policy();
    test_sendmsg_policy();
    test_recvmsg_policy();
    test_shared_raw_helpers();

    puts("verify-sandbox-sockets: restricted-loopback socket coverage passed");
    return 0;
}
"""

pieces = [
    PRELUDE,
    port_restricted,
    classify_endpoint,
    bound_endpoint,
    fd_type,
    remote_endpoint,
    note_fd,
    matches,
    connect_denied,
    connectx_denied,
    note_bind,
    note_listen,
    note_clear,
    note_disconnect,
    note_close,
    note_accept,
    note_remote,
    note_setsockopt,
    connect,
    connectx,
    disconnectx,
    accept_hook,
    close_hook,
    bind,
    listen,
    setsockopt,
    sendto_hook,
    recvfrom_hook,
    sendmsg_hook,
    recvmsg_hook,
    TESTS,
]
harness = "\n".join(pieces) + "\n"

with tempfile.TemporaryDirectory(prefix="shadow-sandbox-sockets-") as tmp:
    test = Path(tmp) / "test.c"
    executable = Path(tmp) / "test"
    test.write_text(harness)
    subprocess.run([
        "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
        str(test), "-o", str(executable),
    ], check=True)
    subprocess.run([str(executable)], check=True)
