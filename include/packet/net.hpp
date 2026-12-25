#pragma once

#include <sys/socket.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace pk {

enum class Proto { Tcp, Udp, Raw };

const char* proto_name(Proto p);
int proto_number(Proto p);  // IANA: TCP 6, UDP 17, Raw 0

bool parse_proto(const std::string& s, Proto& out);

struct Endpoint {
  std::string host = "127.0.0.1";
  std::uint16_t port = 0;
  std::string text() const { return host + ":" + std::to_string(port); }
};

struct RxPacket {
  std::vector<std::uint8_t> data;
  std::string from;
  std::uint64_t now_ns = 0;
  sockaddr_storage peer{};  // sender, for replies
  socklen_t peer_len = 0;
};

// Returns the bytes to send back to the sender; empty means "no reply".
using RxCallback = std::function<std::vector<std::uint8_t>(const RxPacket&)>;

// Receive-after-send: keep the socket open and hand every packet that arrives
// to on_packet. Stops after `count` packets (0 = until idle) or when the peer
// closes. This is the "send one packet and just listen" mode.
struct FollowSink {
  int count = 0;
  int idle_timeout_ms = 2000;
  std::function<void(const std::vector<std::uint8_t>&)> on_packet;
};

// Sends `payload` as the packet body. For TCP the payload is written and —
// when `reply` is non-null — everything the peer sends back until EOF or the
// reply timeout is collected. `half_close` shuts the write side down first;
// plenty of servers treat that as a client abort, so it is off by default.
// `bind_from` (when non-null) is the local source address to bind to first.
// When `follow` is given, `reply` is ignored: every incoming packet goes to the
// sink instead, and the read loop stays open.
bool send_packet(Proto proto, const Endpoint& to, const std::vector<std::uint8_t>& payload,
                 std::vector<std::uint8_t>* reply, int reply_timeout_ms, bool half_close,
                 std::string& err, std::string* used_addr = nullptr,
                 FollowSink* follow = nullptr, const Endpoint* bind_from = nullptr);

struct RecvSpec {
  Proto proto = Proto::Udp;
  Endpoint local;
  bool listen = false;  // TCP: bind + accept one connection instead of connecting out
  int count = 1;        // 0 = until interrupted
  int timeout_ms = 2000;  // 0 = wait forever
  std::size_t max_bytes = 65535;
  int raw_ip_proto = 6;  // raw only: 6 = capture TCP, 17 = capture UDP
  bool capture = false;  // passive port capture mode (AF_PACKET)
  std::string iface;     // capture interface (e.g. "lo", empty = all)
};

// Receiving socket that can be opened *before* the script is compiled, so no
// packet is lost while clang works. open() binds/listens/connects, run() loops.
class RecvSocket {
public:
  RecvSocket() = default;
  ~RecvSocket();
  RecvSocket(const RecvSocket&) = delete;
  RecvSocket& operator=(const RecvSocket&) = delete;

  bool open(const RecvSpec& spec, std::string& err);
  // `idle` (optional) is set when the loop ended because nothing arrived for
  // spec.timeout_ms — that is a normal end, not an error.
  bool run(const RxCallback& on_packet, std::string& err, bool* idle = nullptr);
  bool is_open() const { return fd_ >= 0; }

private:
  RecvSpec spec_;
  int fd_ = -1;
};

// Convenience wrapper: open() + run().
bool recv_packets(const RecvSpec& spec, const RxCallback& on_packet, std::string& err);

}  // namespace pk
