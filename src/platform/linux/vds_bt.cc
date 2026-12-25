// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jihong Min <hurryman2212@gmail.com>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

#include <bluetooth/bluetooth.h>
#include <bluetooth/hci.h>
#include <bluetooth/l2cap.h>

#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "unique_fd.hh"
#include "vds_bt.hh"
#include "vds_io.hh"
#include "vds_log.hh"
#include "vds_protocol.hh"

namespace vds {

namespace {

constexpr int kBtProtocolL2cap = 0;
constexpr std::uint16_t kHidControlPsm = 0x0011;
constexpr std::uint16_t kHidInterruptPsm = 0x0013;
constexpr std::size_t kBtReadBufferSize = 1024;
constexpr int kBtWritePollTimeoutMs = 1000;

constexpr std::size_t kMgmtHeaderSize = 6;
constexpr std::size_t kMgmtReadBufferSize = 2048;
constexpr int kMaxMgmtEventsPerWake = 64;
constexpr std::uint16_t kMgmtIndexNone = 0xffff;
constexpr std::uint8_t kMgmtStatusSuccess = 0x00;

constexpr std::uint16_t kMgmtOpReadIndexList = 0x0003;
constexpr std::uint16_t kMgmtOpReadInfo = 0x0004;
constexpr std::uint16_t kMgmtOpSetConnectable = 0x0007;

constexpr std::uint16_t kMgmtEvCmdComplete = 0x0001;
constexpr std::uint16_t kMgmtEvCmdStatus = 0x0002;
constexpr std::uint16_t kMgmtEvIndexAdded = 0x0004;
constexpr std::uint16_t kMgmtEvIndexRemoved = 0x0005;
constexpr std::uint16_t kMgmtEvNewSettings = 0x0006;

constexpr std::uint32_t kMgmtSettingPowered = 1u << 0;
constexpr std::uint32_t kMgmtSettingConnectable = 1u << 1;
constexpr std::uint32_t kMgmtSettingBredr = 1u << 7;

constexpr auto kMgmtRetryWindow = std::chrono::seconds(5);
constexpr int kMgmtMaxAttemptsPerWindow = 3;

std::uint16_t read_le16(std::span<const std::uint8_t> bytes,
                        std::size_t offset) {
  return static_cast<std::uint16_t>(bytes[offset]) |
         static_cast<std::uint16_t>(
             static_cast<std::uint16_t>(bytes[offset + 1]) << 8);
}

std::uint32_t read_le32(std::span<const std::uint8_t> bytes,
                        std::size_t offset) {
  return static_cast<std::uint32_t>(bytes[offset]) |
         (static_cast<std::uint32_t>(bytes[offset + 1]) << 8) |
         (static_cast<std::uint32_t>(bytes[offset + 2]) << 16) |
         (static_cast<std::uint32_t>(bytes[offset + 3]) << 24);
}

void write_le16(std::span<std::uint8_t> bytes, std::size_t offset,
                std::uint16_t value) {
  bytes[offset] = static_cast<std::uint8_t>(value & 0xffu);
  bytes[offset + 1] = static_cast<std::uint8_t>((value >> 8) & 0xffu);
}

UniqueFd open_mgmt_socket(std::string &error_out) {
  int raw_fd = ::socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,
                        BTPROTO_HCI);
  if (raw_fd < 0 && errno == EINVAL) {
    raw_fd = ::socket(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI);
    if (raw_fd >= 0) {
      UniqueFd fd(raw_fd);
      if (::fcntl(fd.get(), F_SETFD, FD_CLOEXEC) < 0) {
        error_out = "failed to set MGMT socket close-on-exec: " +
                    std::string(std::strerror(errno));
        return {};
      }
      const int flags = ::fcntl(fd.get(), F_GETFL, 0);
      if (flags < 0 || ::fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK) < 0) {
        error_out = "failed to set MGMT socket non-blocking: " +
                    std::string(std::strerror(errno));
        return {};
      }
      raw_fd = fd.release();
    }
  }
  if (raw_fd < 0) {
    error_out = std::strerror(errno);
    return {};
  }

  UniqueFd fd(raw_fd);
  sockaddr_hci sockaddr{};
  sockaddr.hci_family = AF_BLUETOOTH;
  sockaddr.hci_dev = HCI_DEV_NONE;
  sockaddr.hci_channel = HCI_CHANNEL_CONTROL;
  if (::bind(fd.get(), reinterpret_cast<const struct sockaddr *>(&sockaddr),
             sizeof(sockaddr)) < 0) {
    error_out = std::strerror(errno);
    return {};
  }
  return fd;
}

void close_if_open(int &fd) {
  if (fd >= 0) {
    ::close(fd);
    fd = -1;
  }
}

std::string psm_name(std::uint16_t psm) {
  char buffer[7]{};
  std::snprintf(buffer, sizeof(buffer), "0x%04x", psm);
  return buffer;
}

std::string psm_error(std::uint16_t psm, int error) {
  return "Bluetooth L2CAP PSM " + psm_name(psm) + ": " + std::strerror(error);
}

bool try_write_packet(int fd, std::span<const std::uint8_t> bytes) {
  while (true) {
    const ssize_t written =
        ::send(fd, bytes.data(), bytes.size(), MSG_DONTWAIT);
    if (written == static_cast<ssize_t>(bytes.size())) {
      return true;
    }
    if (written < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return false;
      }
      throw std::runtime_error("Bluetooth L2CAP write failed: " +
                               std::string(std::strerror(errno)));
    }
    throw std::runtime_error("Bluetooth L2CAP short packet write");
  }
}

int open_l2cap_socket() {
  int fd =
      ::socket(AF_BLUETOOTH, SOCK_SEQPACKET | SOCK_CLOEXEC, kBtProtocolL2cap);
  if (fd < 0 && errno == EINVAL) {
    fd = ::socket(AF_BLUETOOTH, SOCK_SEQPACKET, kBtProtocolL2cap);
    if (fd >= 0) {
      vds::UniqueFd unique_fd(fd);
      if (::fcntl(unique_fd.get(), F_SETFD, FD_CLOEXEC) < 0) {
        throw std::runtime_error("failed to set socket close-on-exec: " +
                                 std::string(std::strerror(errno)));
      }
      return unique_fd.release();
    }
  }
  if (fd < 0) {
    throw std::runtime_error("failed to open Bluetooth L2CAP socket: " +
                             std::string(std::strerror(errno)));
  }
  return fd;
}

void fill_l2cap_sockaddr(sockaddr_l2 &sockaddr, std::uint16_t psm,
                         std::span<const std::uint8_t, 6> address) {
  sockaddr.l2_family = AF_BLUETOOTH;
  sockaddr.l2_psm = htobs(psm);
  bdaddr_t bdaddr{};
  std::copy(address.begin(), address.end(), bdaddr.b);
  ::bacpy(&sockaddr.l2_bdaddr, &bdaddr);
}

std::string bluetooth_address_string(const bdaddr_t &address) {
  char buffer[18]{};
  if (::ba2str(&address, buffer) < 0) {
    throw std::runtime_error("failed to format Bluetooth address");
  }
  std::string text = buffer;
  std::transform(text.begin(), text.end(), text.begin(), [](char ch) {
    return static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  });
  return text;
}

UniqueFd listen_l2cap_psm(std::uint16_t psm) {
  UniqueFd fd(open_l2cap_socket());
  set_nonblocking(fd.get(), "socket");

  const int reuse = 1;
  if (::setsockopt(fd.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) <
      0) {
    throw std::runtime_error("failed to set " + psm_name(psm) +
                             " listener reuse: " + std::strerror(errno));
  }

  // Require Bluetooth link-key authentication and encryption (prevents
  // unauthenticated HID injection via BD_ADDR spoofing).
  bt_security security{};
  security.level = BT_SECURITY_MEDIUM;
  if (::setsockopt(fd.get(), SOL_BLUETOOTH, BT_SECURITY, &security,
                   sizeof(security)) < 0) {
    throw std::runtime_error("failed to set " + psm_name(psm) +
                             " security level: " + std::strerror(errno));
  }

  const std::array<std::uint8_t, 6> any_address{};
  sockaddr_l2 sockaddr{};
  fill_l2cap_sockaddr(sockaddr, psm, any_address);
  if (::bind(fd.get(), reinterpret_cast<const struct sockaddr *>(&sockaddr),
             sizeof(sockaddr)) < 0) {
    const int error = errno;
    throw std::runtime_error("failed to bind incoming " +
                             psm_error(psm, error));
  }
  if (::listen(fd.get(), 1) < 0) {
    const int error = errno;
    throw std::runtime_error("failed to listen on incoming " +
                             psm_error(psm, error));
  }
  return fd;
}

std::optional<BtAcceptedChannel> accept_l2cap_psm(int listener_fd,
                                                  std::uint16_t psm) {
  sockaddr_l2 peer{};
  socklen_t peer_size = sizeof(peer);
  UniqueFd fd(::accept(listener_fd, reinterpret_cast<struct sockaddr *>(&peer),
                       &peer_size));
  if (!fd) {
    const int error = errno;
    if (error == EAGAIN || error == EWOULDBLOCK || error == EINTR) {
      return {};
    }
    throw std::runtime_error("failed to accept incoming " +
                             psm_error(psm, error));
  }

  if (peer_size < sizeof(peer)) {
    return {};
  }
  if (::fcntl(fd.get(), F_SETFD, FD_CLOEXEC) < 0) {
    throw std::runtime_error("failed to set accepted " + psm_name(psm) +
                             " close-on-exec: " + std::strerror(errno));
  }
  set_nonblocking(fd.get(), "socket");
  return BtAcceptedChannel{
      .address = bluetooth_address_string(peer.l2_bdaddr),
      .fd = std::move(fd),
  };
}

} // namespace

BtMgmtMonitor::BtMgmtMonitor(Logger &logger) {
  std::string error;
  fd_ = open_mgmt_socket(error);
  if (!fd_) {
    logger.log(LogScope::Bluetooth, LogLevel::Warn,
               "Bluetooth MGMT unavailable (" + error +
                   "); automatic connectable management disabled");
    return;
  }

  if (!send_command(kMgmtOpReadIndexList, kMgmtIndexNone, {}, logger)) {
    close();
  }
}

bool BtMgmtMonitor::send_command(std::uint16_t opcode, std::uint16_t index,
                                 std::span<const std::uint8_t> params,
                                 Logger &logger) {
  if (!fd_) {
    return false;
  }

  std::vector<std::uint8_t> packet(kMgmtHeaderSize + params.size());
  write_le16(packet, 0, opcode);
  write_le16(packet, 2, index);
  write_le16(packet, 4, static_cast<std::uint16_t>(params.size()));
  if (!params.empty()) {
    std::copy(params.begin(), params.end(),
              packet.begin() + static_cast<std::ptrdiff_t>(kMgmtHeaderSize));
  }

  while (true) {
    const ssize_t written = ::write(fd_.get(), packet.data(), packet.size());
    if (written == static_cast<ssize_t>(packet.size())) {
      return true;
    }
    if (written < 0 && errno == EINTR) {
      continue;
    }
    const int error = written < 0 ? errno : EIO;
    logger.log(LogScope::Bluetooth, LogLevel::Warn,
               "Bluetooth MGMT write failed: " +
                   std::string(std::strerror(error)));
    return false;
  }
}

void BtMgmtMonitor::request_adapter_info(std::uint16_t index, Logger &logger) {
  if (index == kMgmtIndexNone) {
    return;
  }
  auto &state = adapters_[index];
  if (state.info_requested) {
    return;
  }
  if (send_command(kMgmtOpReadInfo, index, {}, logger)) {
    state.info_requested = true;
  }
}

void BtMgmtMonitor::ensure_connectable(std::uint16_t index, AdapterState &state,
                                       Logger &logger) {
  if (!state.info_loaded || state.set_connectable_pending) {
    return;
  }
  const std::uint32_t required_supported =
      kMgmtSettingConnectable | kMgmtSettingBredr;
  if ((state.supported_settings & required_supported) != required_supported) {
    return;
  }
  const std::uint32_t required_current =
      kMgmtSettingPowered | kMgmtSettingBredr;
  if ((state.current_settings & required_current) != required_current) {
    return;
  }
  if ((state.current_settings & kMgmtSettingConnectable) != 0) {
    return;
  }

  const auto now = std::chrono::steady_clock::now();
  if (state.attempt_window_start == std::chrono::steady_clock::time_point{} ||
      now - state.attempt_window_start >= kMgmtRetryWindow) {
    state.attempt_window_start = now;
    state.recent_attempts = 0;
    state.rate_limit_logged = false;
  }
  if (state.recent_attempts >= kMgmtMaxAttemptsPerWindow) {
    if (!state.rate_limit_logged) {
      state.rate_limit_logged = true;
      logger.log(LogScope::Bluetooth, LogLevel::Warn,
                 "rate-limiting Bluetooth connectable retries hci" +
                     std::to_string(index));
    }
    return;
  }

  const std::array<std::uint8_t, 1> enable{1};
  ++state.recent_attempts;
  if (send_command(kMgmtOpSetConnectable, index, enable, logger)) {
    state.set_connectable_pending = true;
  }
}

void BtMgmtMonitor::handle_event(std::span<const std::uint8_t> packet,
                                 Logger &logger) {
  if (packet.size() < kMgmtHeaderSize) {
    return;
  }

  const std::uint16_t event = read_le16(packet, 0);
  const std::uint16_t index = read_le16(packet, 2);
  const std::uint16_t param_len = read_le16(packet, 4);
  if (packet.size() < kMgmtHeaderSize + param_len) {
    return;
  }
  const auto params = packet.subspan(kMgmtHeaderSize, param_len);

  if (event == kMgmtEvIndexAdded) {
    if (index != kMgmtIndexNone) {
      adapters_[index] = AdapterState{};
      request_adapter_info(index, logger);
    }
    return;
  }

  if (event == kMgmtEvIndexRemoved) {
    adapters_.erase(index);
    return;
  }

  if (event == kMgmtEvNewSettings) {
    if (index == kMgmtIndexNone || params.size() < 4) {
      return;
    }
    const std::uint32_t new_settings = read_le32(params, 0);
    auto it = adapters_.find(index);
    if (it == adapters_.end() || !it->second.info_loaded) {
      request_adapter_info(index, logger);
      return;
    }

    auto &state = it->second;
    const bool was_powered = (state.current_settings & kMgmtSettingPowered) != 0;
    const bool is_powered = (new_settings & kMgmtSettingPowered) != 0;
    state.current_settings = new_settings;
    if (!is_powered || !was_powered) {
      state.attempt_window_start = {};
      state.recent_attempts = 0;
      state.rate_limit_logged = false;
    }
    if (!is_powered || (new_settings & kMgmtSettingConnectable) != 0) {
      state.set_connectable_pending = false;
    }
    ensure_connectable(index, state, logger);
    return;
  }

  if (event == kMgmtEvCmdComplete) {
    if (params.size() < 3) {
      return;
    }
    const std::uint16_t cmd_opcode = read_le16(params, 0);
    const std::uint8_t status = params[2];
    const auto cmd_data = params.subspan(3);

    if (cmd_opcode == kMgmtOpReadIndexList) {
      if (status != kMgmtStatusSuccess || cmd_data.size() < 2) {
        return;
      }
      const std::uint16_t count = read_le16(cmd_data, 0);
      if (cmd_data.size() < 2 + static_cast<std::size_t>(count) * 2) {
        return;
      }
      for (std::uint16_t i = 0; i < count; ++i) {
        const std::uint16_t controller_index =
            read_le16(cmd_data, 2 + static_cast<std::size_t>(i) * 2);
        request_adapter_info(controller_index, logger);
      }
      return;
    }

    if (cmd_opcode == kMgmtOpReadInfo) {
      if (index == kMgmtIndexNone) {
        return;
      }
      auto &state = adapters_[index];
      state.info_requested = false;
      if (status != kMgmtStatusSuccess || cmd_data.size() < 17) {
        return;
      }
      state.supported_settings = read_le32(cmd_data, 9);
      state.current_settings = read_le32(cmd_data, 13);
      state.info_loaded = true;
      ensure_connectable(index, state, logger);
      return;
    }

    if (cmd_opcode == kMgmtOpSetConnectable) {
      if (index == kMgmtIndexNone) {
        return;
      }
      auto it = adapters_.find(index);
      if (it != adapters_.end()) {
        it->second.set_connectable_pending = false;
      }
      if (status != kMgmtStatusSuccess) {
        logger.log(LogScope::Bluetooth, LogLevel::Warn,
                   "failed to enable Bluetooth connectable hci" +
                       std::to_string(index) +
                       " status=" + std::to_string(status));
        return;
      }
      if (cmd_data.size() >= 4) {
        const std::uint32_t updated_settings = read_le32(cmd_data, 0);
        if (it != adapters_.end()) {
          it->second.current_settings = updated_settings;
        }
        if ((updated_settings & kMgmtSettingConnectable) != 0) {
          logger.log(LogScope::Bluetooth, LogLevel::Info,
                     "enabled Bluetooth connectable mode hci" +
                         std::to_string(index));
        }
      }
      return;
    }
    return;
  }

  if (event == kMgmtEvCmdStatus) {
    if (params.size() < 3) {
      return;
    }
    const std::uint16_t cmd_opcode = read_le16(params, 0);
    const std::uint8_t status = params[2];
    if (index == kMgmtIndexNone) {
      return;
    }
    auto it = adapters_.find(index);
    if (cmd_opcode == kMgmtOpReadInfo && it != adapters_.end()) {
      it->second.info_requested = false;
    } else if (cmd_opcode == kMgmtOpSetConnectable) {
      if (it != adapters_.end()) {
        it->second.set_connectable_pending = false;
      }
      if (status != kMgmtStatusSuccess) {
        logger.log(LogScope::Bluetooth, LogLevel::Warn,
                   "failed to enable Bluetooth connectable hci" +
                       std::to_string(index) +
                       " status=" + std::to_string(status));
      }
    }
  }
}

void BtMgmtMonitor::drain(Logger &logger) {
  if (!fd_) {
    return;
  }

  std::array<std::uint8_t, kMgmtReadBufferSize> buffer{};
  for (int i = 0; i < kMaxMgmtEventsPerWake && fd_; ++i) {
    const ssize_t got = ::read(fd_.get(), buffer.data(), buffer.size());
    if (got < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        break;
      }
      logger.log(LogScope::Bluetooth, LogLevel::Warn,
                 "Bluetooth MGMT read failed: " +
                     std::string(std::strerror(errno)) +
                     "; disabling connectable monitor");
      close();
      break;
    }
    if (got == 0) {
      logger.log(LogScope::Bluetooth, LogLevel::Warn,
                 "Bluetooth MGMT socket closed; disabling connectable monitor");
      close();
      break;
    }
    handle_event(std::span(buffer.data(), static_cast<std::size_t>(got)),
                 logger);
  }
}

BtL2capAcceptor::BtL2capAcceptor()
    : control_listener_fd_(listen_l2cap_psm(kHidControlPsm)),
      interrupt_listener_fd_(listen_l2cap_psm(kHidInterruptPsm)) {}

std::optional<BtAcceptedChannel> BtL2capAcceptor::accept_control() {
  return accept_l2cap_psm(control_listener_fd_.get(), kHidControlPsm);
}

std::optional<BtAcceptedChannel> BtL2capAcceptor::accept_interrupt() {
  return accept_l2cap_psm(interrupt_listener_fd_.get(), kHidInterruptPsm);
}

BtL2capBackend::BtL2capBackend(std::string address, UniqueFd control_fd,
                               UniqueFd interrupt_fd)
    : address_(std::move(address)), control_fd_(control_fd.release()),
      interrupt_fd_(interrupt_fd.release()) {}

BtL2capBackend::~BtL2capBackend() {
  close_if_open(interrupt_fd_);
  close_if_open(control_fd_);
}

BtL2capBackend::BtL2capBackend(BtL2capBackend &&other) noexcept
    : address_(std::move(other.address_)), control_fd_(other.control_fd_),
      interrupt_fd_(other.interrupt_fd_) {
  other.control_fd_ = -1;
  other.interrupt_fd_ = -1;
}

BtL2capBackend &BtL2capBackend::operator=(BtL2capBackend &&other) noexcept {
  if (this == &other) {
    return *this;
  }

  close_if_open(interrupt_fd_);
  close_if_open(control_fd_);
  address_ = std::move(other.address_);
  control_fd_ = other.control_fd_;
  interrupt_fd_ = other.interrupt_fd_;
  other.control_fd_ = -1;
  other.interrupt_fd_ = -1;
  return *this;
}

void BtL2capBackend::send_output_report(std::span<const std::uint8_t> report) {
  if (interrupt_fd_ < 0) {
    return;
  }
  const auto packet = hidp_output_packet(report);
  write_full(interrupt_fd_, packet, "Bluetooth L2CAP", kBtWritePollTimeoutMs);
}

bool BtL2capBackend::try_send_output_report(
    std::span<const std::uint8_t> report) {
  if (interrupt_fd_ < 0) {
    return false;
  }
  const auto packet = hidp_output_packet(report);
  return try_write_packet(interrupt_fd_, packet);
}

void BtL2capBackend::send_feature_get(std::uint8_t report_id) {
  if (control_fd_ < 0) {
    return;
  }
  const auto packet = feature_get_packet(report_id);
  write_full(control_fd_, packet, "Bluetooth L2CAP", kBtWritePollTimeoutMs);
}

void BtL2capBackend::send_feature_set(std::span<const std::uint8_t> report) {
  if (control_fd_ < 0) {
    return;
  }
  const auto packet = feature_set_packet(report);
  if (!packet.empty()) {
    write_full(control_fd_, packet, "Bluetooth L2CAP", kBtWritePollTimeoutMs);
  }
}

std::optional<std::vector<std::uint8_t>> BtL2capBackend::read_feature_report() {
  std::array<std::uint8_t, kBtReadBufferSize> buffer{};
  const ssize_t got = ::read(control_fd_, buffer.data(), buffer.size());
  if (got < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
      return std::nullopt;
    }
    throw std::runtime_error("Bluetooth L2CAP control read failed: " +
                             std::string(std::strerror(errno)));
  }
  if (got == 0) {
    throw std::runtime_error("Bluetooth L2CAP control channel closed");
  }
  return bt_feature_to_usb_feature_reply(
      std::span(buffer.data(), static_cast<std::size_t>(got)));
}

std::optional<std::vector<std::uint8_t>>
BtL2capBackend::read_interrupt_packet() {
  std::array<std::uint8_t, kBtReadBufferSize> buffer{};
  const ssize_t got = ::read(interrupt_fd_, buffer.data(), buffer.size());
  if (got < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
      return std::nullopt;
    }
    throw std::runtime_error("Bluetooth L2CAP read failed: " +
                             std::string(std::strerror(errno)));
  }
  if (got == 0) {
    throw std::runtime_error("Bluetooth L2CAP interrupt channel closed");
  }
  return std::vector<std::uint8_t>(
      buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(got));
}

} // namespace vds
