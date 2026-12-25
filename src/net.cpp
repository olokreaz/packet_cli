#include "packet/net.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(__linux__)
#include <net/ethernet.h>
#include <net/if.h>
#include <netpacket/packet.h>
#endif

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>

namespace pk {
namespace {

std::string sys_err(const std::string& what) { return what + ": " + std::strerror(errno); }

struct Addr {
  sockaddr_storage sa{};
  socklen_t len = 0;
  int family = AF_UNSPEC;
};

// Resolves a host:port. Results are ordered IPv4 first: on a dual stack host
// the IPv6 route is often the one that silently blackholes.
bool resolve_all(const Endpoint& ep, int socktype, bool passive, std::vector<Addr>& out,
                 std::string& err) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = socktype;
  if (passive) hints.ai_flags = AI_PASSIVE;

  addrinfo* res = nullptr;
  const std::string port = std::to_string(ep.port);
  const char* host = (passive && ep.host.empty()) ? nullptr : ep.host.c_str();
  int rc = ::getaddrinfo(host, port.c_str(), &hints, &res);
  if (rc != 0) {
    err = "cannot resolve " + ep.text() + ": " + ::gai_strerror(rc);
    return false;
  }

  std::vector<Addr> v6;
  for (addrinfo* ai = res; ai; ai = ai->ai_next) {
    Addr a;
    std::memcpy(&a.sa, ai->ai_addr, ai->ai_addrlen);
    a.len = ai->ai_addrlen;
    a.family = ai->ai_family;
    (a.family == AF_INET ? out : v6).push_back(a);
  }
  ::freeaddrinfo(res);
  out.insert(out.end(), v6.begin(), v6.end());
  if (out.empty()) {
    err = "no usable address for " + ep.text();
    return false;
  }
  return true;
}

std::string addr_text(const sockaddr* sa) {
  char host[INET6_ADDRSTRLEN] = {0};
  if (sa->sa_family == AF_INET) {
    const auto* v4 = reinterpret_cast<const sockaddr_in*>(sa);
    ::inet_ntop(AF_INET, &v4->sin_addr, host, sizeof host);
    return std::string(host) + ":" + std::to_string(ntohs(v4->sin_port));
  }
  if (sa->sa_family == AF_INET6) {
    const auto* v6 = reinterpret_cast<const sockaddr_in6*>(sa);
    ::inet_ntop(AF_INET6, &v6->sin6_addr, host, sizeof host);
    return std::string("[") + host + "]:" + std::to_string(ntohs(v6->sin6_port));
  }
  return "?";
}

std::uint64_t steady_now_ns() {
  using namespace std::chrono;
  return duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count();
}

void set_socket_timeouts(int fd, int ms) {
  timeval tv{};
  tv.tv_sec = ms / 1000;
  tv.tv_usec = (ms % 1000) * 1000;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

// Waits until fd is readable (POLLIN) or writable (POLLOUT).
// 1 = ready, 0 = timeout, -1 = error. `ms` <= 0 waits forever.
int wait_fd(int fd, int ms, short events) {
  pollfd p{};
  p.fd = fd;
  p.events = events;
  int rc;
  do {
    rc = ::poll(&p, 1, ms > 0 ? ms : -1);
  } while (rc < 0 && errno == EINTR);
  if (rc < 0) return -1;
  return rc == 0 ? 0 : 1;
}

bool connect_timeout(int fd, const sockaddr* sa, socklen_t len, int timeout_ms, std::string& err,
                     const std::string& what) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags < 0) {
    err = sys_err("fcntl");
    return false;
  }
  if (::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    err = sys_err("fcntl(O_NONBLOCK)");
    return false;
  }

  bool ok = true;
  int rc = ::connect(fd, sa, len);
  if (rc != 0) {
    if (errno != EINPROGRESS && errno != EAGAIN) {
      err = sys_err("connect " + what);
      ok = false;
    } else {
      int ready = wait_fd(fd, timeout_ms, POLLOUT);
      if (ready < 0) {
        err = sys_err("poll");
        ok = false;
      } else if (ready == 0) {
        err = "connect " + what + ": timeout";
        ok = false;
      } else {
        int so_err = 0;
        socklen_t so_len = sizeof so_err;
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0) {
          err = sys_err("getsockopt(SO_ERROR)");
          ok = false;
        } else if (so_err != 0) {
          errno = so_err;
          err = sys_err("connect " + what);
          ok = false;
        }
      }
    }
  }

  ::fcntl(fd, F_SETFL, flags);
  return ok;
}

bool write_all(int fd, const std::uint8_t* data, std::size_t len, std::string& err) {
  std::size_t off = 0;
  while (off < len) {
    ssize_t n = ::send(fd, data + off, len - off, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR) continue;
      err = sys_err("send");
      return false;
    }
    off += static_cast<std::size_t>(n);
  }
  return true;
}

// Reads until the peer closes, the timeout expires, or the buffer is full.
bool read_reply(int fd, int timeout_ms, std::vector<std::uint8_t>& out, std::string& err) {
  std::uint8_t buf[16384];
  for (;;) {
    int ready = wait_fd(fd, timeout_ms, POLLIN);
    if (ready < 0) {
      err = sys_err("poll");
      return false;
    }
    if (ready == 0) return true;  // quiet peer: what we have is the reply
    ssize_t n = ::recv(fd, buf, sizeof buf, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) return true;
      err = sys_err("recv");
      return false;
    }
    if (n == 0) return true;  // orderly shutdown
    out.insert(out.end(), buf, buf + n);
  }
}

bool match_capture_packet(const std::uint8_t* buf, std::size_t len, const RecvSpec& spec,
                          std::string& from) {
  if (!buf || len == 0) return false;

  std::size_t offset = 0;
  if (len >= 14) {
    const std::uint16_t ethertype = static_cast<std::uint16_t>((buf[12] << 8) | buf[13]);
    if (ethertype == 0x0800 || ethertype == 0x86dd) {
      offset = 14;
    }
  }

  const std::size_t rem = len - offset;
  if (rem < 20) return false;

  const std::uint8_t version = buf[offset] >> 4;

  if (version == 4) {
    const std::uint8_t ihl = static_cast<std::uint8_t>((buf[offset] & 0x0f) * 4);
    if (ihl < 20 || rem < ihl) return false;

    const std::uint8_t ip_proto = buf[offset + 9];
    if (spec.proto == Proto::Tcp && ip_proto != 6) return false;
    if (spec.proto == Proto::Udp && ip_proto != 17) return false;

    std::uint16_t sport = 0, dport = 0;
    const std::size_t l4_rem = rem - ihl;
    if (ip_proto == 6) {
      if (l4_rem < 20) return false;
      sport = static_cast<std::uint16_t>((buf[offset + ihl] << 8) | buf[offset + ihl + 1]);
      dport = static_cast<std::uint16_t>((buf[offset + ihl + 2] << 8) | buf[offset + ihl + 3]);
    } else if (ip_proto == 17) {
      if (l4_rem < 8) return false;
      sport = static_cast<std::uint16_t>((buf[offset + ihl] << 8) | buf[offset + ihl + 1]);
      dport = static_cast<std::uint16_t>((buf[offset + ihl + 2] << 8) | buf[offset + ihl + 3]);
    } else {
      if (spec.proto != Proto::Raw) return false;
    }

    const std::uint16_t target_port = spec.local.port;
    if (target_port > 0 && sport != target_port && dport != target_port) {
      return false;
    }

    char sbuf[24], dbuf[24];
    std::snprintf(sbuf, sizeof sbuf, "%u.%u.%u.%u", buf[offset + 12], buf[offset + 13],
                  buf[offset + 14], buf[offset + 15]);
    std::snprintf(dbuf, sizeof dbuf, "%u.%u.%u.%u", buf[offset + 16], buf[offset + 17],
                  buf[offset + 18], buf[offset + 19]);

    from = std::string(sbuf) + ":" + std::to_string(sport) + " -> " + std::string(dbuf) + ":" +
           std::to_string(dport);
    return true;
  } else if (version == 6) {
    if (rem < 40) return false;
    const std::uint8_t next_hdr = buf[offset + 6];
    if (spec.proto == Proto::Tcp && next_hdr != 6) return false;
    if (spec.proto == Proto::Udp && next_hdr != 17) return false;

    std::uint16_t sport = 0, dport = 0;
    const std::size_t l4_rem = rem - 40;
    if (next_hdr == 6) {
      if (l4_rem < 20) return false;
      sport = static_cast<std::uint16_t>((buf[offset + 40] << 8) | buf[offset + 40 + 1]);
      dport = static_cast<std::uint16_t>((buf[offset + 40 + 2] << 8) | buf[offset + 40 + 3]);
    } else if (next_hdr == 17) {
      if (l4_rem < 8) return false;
      sport = static_cast<std::uint16_t>((buf[offset + 40] << 8) | buf[offset + 40 + 1]);
      dport = static_cast<std::uint16_t>((buf[offset + 40 + 2] << 8) | buf[offset + 40 + 3]);
    } else {
      if (spec.proto != Proto::Raw) return false;
    }

    const std::uint16_t target_port = spec.local.port;
    if (target_port > 0 && sport != target_port && dport != target_port) {
      return false;
    }

    std::string saddr, daddr;
    for (int i = 0; i < 16; i += 2) {
      char b[8];
      std::snprintf(b, sizeof b, "%s%x", i ? ":" : "",
                    (unsigned)((buf[offset + 8 + i] << 8) | buf[offset + 8 + i + 1]));
      saddr += b;
      std::snprintf(b, sizeof b, "%s%x", i ? ":" : "",
                    (unsigned)((buf[offset + 24 + i] << 8) | buf[offset + 24 + i + 1]));
      daddr += b;
    }

    from = "[" + saddr + "]:" + std::to_string(sport) + " -> [" + daddr + "]:" +
           std::to_string(dport);
    return true;
  }

  return false;
}

}  // namespace

const char* proto_name(Proto p) {
  switch (p) {
    case Proto::Tcp: return "tcp";
    case Proto::Udp: return "udp";
    case Proto::Raw: return "raw";
  }
  return "?";
}

int proto_number(Proto p) {
  switch (p) {
    case Proto::Tcp: return 6;
    case Proto::Udp: return 17;
    case Proto::Raw: return 0;
  }
  return 0;
}

bool parse_proto(const std::string& s, Proto& out) {
  if (s == "tcp" || s == "TCP") { out = Proto::Tcp; return true; }
  if (s == "udp" || s == "UDP") { out = Proto::Udp; return true; }
  if (s == "raw" || s == "RAW" || s == "ip") { out = Proto::Raw; return true; }
  return false;
}

bool send_packet(Proto proto, const Endpoint& to, const std::vector<std::uint8_t>& payload,
                 std::vector<std::uint8_t>* reply, int reply_timeout_ms, bool half_close,
                 std::string& err, std::string* used_addr, FollowSink* follow,
                 const Endpoint* bind_from) {
  const int timeout_ms = reply_timeout_ms < 0 ? 2000 : reply_timeout_ms;

  if (used_addr) used_addr->clear();

  if (proto == Proto::Raw) {
    int fd = ::socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) {
      err = sys_err("socket(SOCK_RAW) — raw sockets need root or CAP_NET_RAW");
      return false;
    }
    int one = 1;
    ::setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof one);

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(to.port);
    if (::inet_pton(AF_INET, to.host.c_str(), &dst.sin_addr) != 1) {
      err = "raw mode needs a literal IPv4 --host, got: " + to.host;
      ::close(fd);
      return false;
    }
    ssize_t n = ::sendto(fd, payload.data(), payload.size(), 0,
                         reinterpret_cast<sockaddr*>(&dst), sizeof dst);
    const int saved = errno;
    ::close(fd);
    if (n < 0) {
      errno = saved;
      err = sys_err("sendto(raw)");
      return false;
    }
    if (used_addr) *used_addr = to.host + ":" + std::to_string(to.port);
    return true;
  }

  std::vector<Addr> addrs;
  if (!resolve_all(to, proto == Proto::Tcp ? SOCK_STREAM : SOCK_DGRAM, false, addrs, err))
    return false;

  std::string last_err;
  for (const Addr& dst : addrs) {
    const std::string where = addr_text(reinterpret_cast<const sockaddr*>(&dst.sa));
    int fd = ::socket(dst.family, proto == Proto::Tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (fd < 0) {
      last_err = sys_err("socket");
      continue;
    }
    set_socket_timeouts(fd, timeout_ms);
    if (proto == Proto::Tcp) {
      int one = 1;
      ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    } else {
      // Without this, `-h 255.255.255.255` fails with a bare EACCES.
      int one = 1;
      ::setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof one);
    }

    if (bind_from) {
      std::vector<Addr> local_addrs;
      std::string berr;
      if (!resolve_all(*bind_from, proto == Proto::Tcp ? SOCK_STREAM : SOCK_DGRAM,
                       /*passive=*/true, local_addrs, berr)) {
        err = berr;
        ::close(fd);
        return false;
      }
      const Addr& from = local_addrs.front();
      if (::bind(fd, reinterpret_cast<const sockaddr*>(&from.sa), from.len) != 0) {
        err = sys_err("bind " + bind_from->text());
        ::close(fd);
        return false;
      }
    }

    if (!connect_timeout(fd, reinterpret_cast<const sockaddr*>(&dst.sa), dst.len, timeout_ms,
                         last_err, where)) {
      ::close(fd);
      continue;
    }

    bool ok = true;
    if (proto == Proto::Tcp) {
      ok = write_all(fd, payload.data(), payload.size(), last_err);
      if (ok && half_close) ::shutdown(fd, SHUT_WR);
      if (ok && reply && !follow) ok = read_reply(fd, timeout_ms, *reply, last_err);
    } else {
      if (::send(fd, payload.data(), payload.size(), MSG_NOSIGNAL) < 0) {
        last_err = sys_err("send");
        ok = false;
      } else if (reply && !follow && wait_fd(fd, timeout_ms, POLLIN) > 0) {
        std::uint8_t buf[65535];
        ssize_t r = ::recv(fd, buf, sizeof buf, 0);
        if (r > 0) reply->assign(buf, buf + r);
      }
    }

    // One packet out, then keep listening on the same socket.
    if (ok && follow) {
      std::uint8_t buf[65536];
      int got = 0;
      for (;;) {
        if (follow->count > 0 && got >= follow->count) break;
        const int ready = wait_fd(fd, follow->idle_timeout_ms, POLLIN);
        if (ready < 0) {
          last_err = sys_err("poll");
          ok = false;
          break;
        }
        if (ready == 0) break;  // silent peer: we are done following
        const ssize_t r = ::recv(fd, buf, sizeof buf, 0);
        if (r < 0) {
          if (errno == EINTR) continue;
          last_err = sys_err("recv");
          ok = false;
          break;
        }
        if (r == 0) break;  // orderly shutdown on a stream socket
        ++got;
        follow->on_packet(std::vector<std::uint8_t>(buf, buf + r));
      }
    }
    ::close(fd);
    if (ok) {
      if (used_addr) *used_addr = where;
      return true;
    }
  }

  err = last_err.empty() ? "no address to send to" : last_err;
  return false;
}

RecvSocket::~RecvSocket() {
  if (fd_ >= 0) ::close(fd_);
}

bool RecvSocket::open(const RecvSpec& spec, std::string& err) {
  spec_ = spec;
  if (spec.capture) {
#if defined(AF_PACKET) && defined(__linux__)
    fd_ = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd_ < 0) {
      err = sys_err("socket(AF_PACKET) — capture mode needs root or CAP_NET_RAW");
      return false;
    }
    if (!spec.iface.empty()) {
      sockaddr_ll sll{};
      sll.sll_family = AF_PACKET;
      sll.sll_protocol = htons(ETH_P_ALL);
      sll.sll_ifindex = static_cast<int>(::if_nametoindex(spec.iface.c_str()));
      if (sll.sll_ifindex == 0) {
        err = "unknown interface: " + spec.iface;
        ::close(fd_);
        fd_ = -1;
        return false;
      }
      if (::bind(fd_, reinterpret_cast<sockaddr*>(&sll), sizeof sll) != 0) {
        err = sys_err("bind interface " + spec.iface);
        ::close(fd_);
        fd_ = -1;
        return false;
      }
    }
    set_socket_timeouts(fd_, spec.timeout_ms);
    return true;
#else
    err = "capture mode (AF_PACKET) is only supported on Linux";
    return false;
#endif
  }

  const bool tcp = spec.proto == Proto::Tcp;
  const bool udp = spec.proto == Proto::Udp;
  const bool raw = spec.proto == Proto::Raw;

  std::vector<Addr> local_addrs;
  if (!resolve_all(spec.local, tcp ? SOCK_STREAM : SOCK_DGRAM, /*passive=*/true, local_addrs, err))
    return false;
  const Addr& local = local_addrs.front();
  const int family = raw ? AF_INET : local.family;

  fd_ = ::socket(family, tcp ? SOCK_STREAM : (udp ? SOCK_DGRAM : SOCK_RAW),
                 raw ? spec.raw_ip_proto : 0);
  if (fd_ < 0) {
    err = raw ? sys_err("socket(SOCK_RAW) — raw sockets need root or CAP_NET_RAW")
              : sys_err("socket");
    return false;
  }
  set_socket_timeouts(fd_, spec.timeout_ms);

  if (tcp || udp) {
    int one = 1;
    ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (udp) ::setsockopt(fd_, SOL_SOCKET, SO_BROADCAST, &one, sizeof one);
  }

  if (tcp) {
    if (spec.listen) {
      if (::bind(fd_, reinterpret_cast<const sockaddr*>(&local.sa), local.len) != 0 ||
          ::listen(fd_, 8) != 0) {
        err = sys_err("bind/listen " + spec.local.text());
        return false;
      }
    } else if (!connect_timeout(fd_, reinterpret_cast<const sockaddr*>(&local.sa), local.len,
                                spec.timeout_ms, err, spec.local.text())) {
      return false;
    }
  } else if (udp) {
    if (::bind(fd_, reinterpret_cast<const sockaddr*>(&local.sa), local.len) != 0) {
      err = sys_err("bind " + spec.local.text());
      return false;
    }
  } else if (!spec.local.host.empty() && spec.local.host != "0.0.0.0") {
    // Raw socket: narrow the capture to one local address when given.
    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = 0;
    if (::inet_pton(AF_INET, spec.local.host.c_str(), &bind_addr.sin_addr) == 1) {
      if (::bind(fd_, reinterpret_cast<sockaddr*>(&bind_addr), sizeof bind_addr) != 0) {
        err = sys_err("bind " + spec.local.host);
        return false;
      }
    }
  }
  return true;
}

bool RecvSocket::run(const RxCallback& on_packet, std::string& err, bool* idle) {
  if (idle) *idle = false;
  if (fd_ < 0) {
    err = "socket is not open";
    return false;
  }
  const RecvSpec& spec = spec_;
  const bool tcp = spec.proto == Proto::Tcp;
  const bool udp = spec.proto == Proto::Udp;
  const bool raw = spec.proto == Proto::Raw;

  int served = 0;
  bool ok = true;
  std::vector<std::uint8_t> buf(spec.max_bytes);
  bool raw_reply_warned = false;

  // Hands one packet to the callback and pushes its reply back: on the accepted
  // stream (reply_fd >= 0), to the datagram sender, or nowhere for raw captures.
  auto deliver = [&](const std::uint8_t* data, std::size_t len, const std::string& from,
                     const sockaddr_storage* peer, socklen_t peer_len, int reply_fd) {
    RxPacket pkt;
    pkt.data.assign(data, data + len);
    pkt.from = from;
    pkt.now_ns = steady_now_ns();
    if (peer && peer_len) {
      pkt.peer = *peer;
      pkt.peer_len = peer_len;
    }
    std::vector<std::uint8_t> reply = on_packet(pkt);
    ++served;
    if (reply.empty()) return;
    if (reply_fd >= 0) {
      ::send(reply_fd, reply.data(), reply.size(), MSG_NOSIGNAL);
    } else if (peer && peer_len) {
      ::sendto(fd_, reply.data(), reply.size(), MSG_NOSIGNAL,
               reinterpret_cast<const sockaddr*>(peer), peer_len);
    } else if (!raw_reply_warned) {
      std::fprintf(stderr, "packet_cli: replies are not supported for raw captures\n");
      raw_reply_warned = true;
    }
  };

  while (spec.count == 0 || served < spec.count) {
    if (spec.capture) {
      int ready = wait_fd(fd_, spec.timeout_ms, POLLIN);
      if (ready < 0) {
        err = sys_err("poll");
        ok = false;
        break;
      }
      if (ready == 0) {
        if (idle) *idle = true;
        break;
      }
      ssize_t n = ::recv(fd_, buf.data(), buf.size(), 0);
      if (n < 0) {
        if (errno == EINTR) continue;
        err = sys_err("recv");
        ok = false;
        break;
      }
      if (n == 0) break;

      std::string from;
      if (!match_capture_packet(buf.data(), static_cast<std::size_t>(n), spec, from)) {
        continue;
      }

      deliver(buf.data(), static_cast<std::size_t>(n), from, nullptr, 0, -1);
      continue;
    }

    if (tcp && spec.listen) {
      int ready = wait_fd(fd_, spec.timeout_ms, POLLIN);
      if (ready < 0) {
        err = sys_err("poll");
        ok = false;
        break;
      }
      if (ready == 0) {
        // Nothing connected within the idle timeout: a normal end, not an error.
        if (idle) *idle = true;
        break;
      }

      sockaddr_storage peer{};
      socklen_t peer_len = sizeof peer;
      int conn = ::accept(fd_, reinterpret_cast<sockaddr*>(&peer), &peer_len);
      if (conn < 0) {
        if (errno == EINTR) continue;
        err = sys_err("accept");
        ok = false;
        break;
      }
      set_socket_timeouts(conn, spec.timeout_ms);
      const std::string from = addr_text(reinterpret_cast<sockaddr*>(&peer));
      for (;;) {
        if (wait_fd(conn, spec.timeout_ms, POLLIN) <= 0) break;
        ssize_t n = ::recv(conn, buf.data(), buf.size(), 0);
        if (n <= 0) break;
        deliver(buf.data(), static_cast<std::size_t>(n), from, &peer, peer_len, conn);
        if (spec.count != 0 && served >= spec.count) break;
      }
      ::close(conn);
      continue;
    }

    int ready = wait_fd(fd_, spec.timeout_ms, POLLIN);
    if (ready < 0) {
      err = sys_err("poll");
      ok = false;
      break;
    }
    if (ready == 0) {
      if (idle) *idle = true;
      break;
    }

    ssize_t n;
    std::string from;
    sockaddr_storage peer{};
    socklen_t peer_len = 0;
    if (udp || raw) {
      peer_len = sizeof peer;
      n = ::recvfrom(fd_, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&peer), &peer_len);
      from = raw ? std::string("ip") : addr_text(reinterpret_cast<sockaddr*>(&peer));
    } else {
      n = ::recv(fd_, buf.data(), buf.size(), 0);
      from = spec.local.text();
    }
    if (n < 0) {
      if (errno == EINTR) continue;
      err = sys_err("recv");
      ok = false;
      break;
    }
    if (n == 0) break;  // orderly shutdown on a stream socket
    deliver(buf.data(), static_cast<std::size_t>(n), from, raw ? nullptr : &peer, peer_len,
            tcp ? fd_ : -1);
  }

  return ok;
}

bool recv_packets(const RecvSpec& spec, const RxCallback& on_packet, std::string& err) {
  RecvSocket sock;
  if (!sock.open(spec, err)) return false;
  return sock.run(on_packet, err);
}

}  // namespace pk
