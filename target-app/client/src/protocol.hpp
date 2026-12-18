#pragma once

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <optional>
#include <stdexcept>
#include <string>

namespace aegis {

class TcpClient {
public:
    TcpClient() = default;
    ~TcpClient() { close_conn(); }

    TcpClient(const TcpClient&) = delete;
    TcpClient& operator=(const TcpClient&) = delete;

    void connect_to(const std::string& host, uint16_t port) {
        close_conn();

        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;

        addrinfo* res = nullptr;
        const std::string port_str = std::to_string(port);
        int rc = ::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
        if (rc != 0) {
            throw std::runtime_error(std::string("getaddrinfo failed: ") + gai_strerror(rc));
        }

        int sock = -1;
        int last_err = 0;
        for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
            sock = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
            if (sock < 0) {
                last_err = errno;
                continue;
            }
            if (::connect(sock, p->ai_addr, p->ai_addrlen) == 0) {
                break;
            }
            last_err = errno;
            ::close(sock);
            sock = -1;
        }
        ::freeaddrinfo(res);

        if (sock < 0) {
            throw std::runtime_error("Failed to connect to " + host + ":" + port_str +
                                     " (" + std::strerror(last_err) + ")");
        }
        fd_ = sock;
    }

    void send_line(const std::string& line) {
        if (fd_ < 0) {
            throw std::runtime_error("Socket not connected");
        }
        std::string payload = line + "\n";
        size_t sent = 0;
        while (sent < payload.size()) {
#ifdef MSG_NOSIGNAL
            const int flags = MSG_NOSIGNAL;
#else
            const int flags = 0;
#endif
            ssize_t n = ::send(fd_, payload.data() + sent, payload.size() - sent, flags);
            if (n < 0) {
                if (errno == EINTR) continue;
                throw std::runtime_error(std::string("send() failed: ") + std::strerror(errno));
            }
            if (n == 0) {
                throw std::runtime_error("send() returned 0");
            }
            sent += static_cast<size_t>(n);
        }
    }

    std::optional<std::string> recv_line() {
        static constexpr size_t MAX_LINE_BYTES = 16384;
        if (fd_ < 0) return std::nullopt;
        while (true) {
            auto pos = recv_buf_.find('\n');
            if (pos != std::string::npos) {
                std::string line = recv_buf_.substr(0, pos);
                if (!line.empty() && line.back() == '\r') {
                    line.pop_back();
                }
                recv_buf_.erase(0, pos + 1);
                return line;
            }
            if (recv_buf_.size() >= MAX_LINE_BYTES) {
                recv_buf_.clear();
                return std::nullopt;
            }
            char tmp[512];
            ssize_t n = ::recv(fd_, tmp, sizeof(tmp), 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                return std::nullopt;
            }
            if (n == 0) {
                if (!recv_buf_.empty()) {
                    std::string tail = std::move(recv_buf_);
                    recv_buf_.clear();
                    if (!tail.empty() && tail.back() == '\r') {
                        tail.pop_back();
                    }
                    return tail;
                }
                return std::nullopt;
            }
            recv_buf_.append(tmp, static_cast<size_t>(n));
        }
    }

    void close_conn() {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        recv_buf_.clear();
    }

    bool connected() const { return fd_ >= 0; }

private:
    int fd_ = -1;
    std::string recv_buf_;
};

} // namespace aegis
