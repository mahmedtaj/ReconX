#include "HttpAnalyzer.hpp"
#include <asio.hpp>
#include <iostream>
#include <sstream>
#include <vector>
#include <cstring>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <netdb.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

namespace reconx {

static void parseUrl(const std::string& url, std::string& host, std::string& path, bool& useSsl, int& port) {
    std::string u = url;
    useSsl = false;
    port = 80;
    path = "/";
    host = u;

    if (u.find("https://") == 0) {
        useSsl = true;
        port = 443;
        u = u.substr(8);
    } else if (u.find("http://") == 0) {
        u = u.substr(7);
    }

    size_t slashPos = u.find('/');
    if (slashPos != std::string::npos) {
        host = u.substr(0, slashPos);
        path = u.substr(slashPos);
    } else {
        host = u;
    }

    size_t colonPos = host.find(':');
    if (colonPos != std::string::npos) {
        try { port = std::stoi(host.substr(colonPos + 1)); } catch(...) {}
        host = host.substr(0, colonPos);
    }
}

static void parseHttpResponse(const std::string& raw, HttpResult& result) {
    std::istringstream responseStream(raw);
    std::string httpVersion;
    responseStream >> httpVersion;
    responseStream >> result.statusCode;
    std::getline(responseStream, result.statusText);

    std::string header;
    while (std::getline(responseStream, header) && header != "\r") {
        if (!header.empty() && header.back() == '\r') header.pop_back();

        size_t colonPos = header.find(':');
        if (colonPos != std::string::npos) {
            std::string key = header.substr(0, colonPos);
            std::string value = header.substr(colonPos + 1);
            if (!value.empty() && value[0] == ' ') value = value.substr(1);

            result.headers.push_back({key, value});

            if (key == "Server") result.serverHeader = value;
            if (key == "Location") result.redirects.push_back(value);
        }
    }
}

static HttpResult analyzeHttps(const std::string& url, const std::string& host,
                                const std::string& path, int port, int timeoutMs) {
    HttpResult result;
    result.url = url;

    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    const SSL_METHOD* method = TLS_client_method();
    SSL_CTX* ctx = SSL_CTX_new(method);
    if (!ctx) {
        result.error = "Failed to create SSL context";
        return result;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);

    struct addrinfo hints{};
    struct addrinfo* res = nullptr;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) {
        result.error = "DNS resolution failed for " + host;
        SSL_CTX_free(ctx);
        return result;
    }

    int sockfd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sockfd < 0) {
        result.error = "Failed to create socket";
        freeaddrinfo(res);
        SSL_CTX_free(ctx);
        return result;
    }

    struct timeval tv;
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(sockfd, res->ai_addr, res->ai_addrlen) < 0) {
        result.error = "TCP connection failed to " + host + ":" + std::to_string(port);
        close(sockfd);
        freeaddrinfo(res);
        SSL_CTX_free(ctx);
        return result;
    }
    freeaddrinfo(res);

    SSL* ssl = SSL_new(ctx);
    SSL_set_fd(ssl, sockfd);
    SSL_set_tlsext_host_name(ssl, host.c_str());

    if (SSL_connect(ssl) <= 0) {
        result.error = "TLS handshake failed; server may not support TLS on this port.";
        SSL_free(ssl);
        close(sockfd);
        SSL_CTX_free(ctx);
        return result;
    }

    std::string request = "GET " + path + " HTTP/1.1\r\n";
    request += "Host: " + host + "\r\n";
    request += "User-Agent: ReconX/1.0\r\n";
    request += "Accept: */*\r\n";
    request += "Connection: close\r\n\r\n";

    SSL_write(ssl, request.data(), static_cast<int>(request.size()));

    std::string raw;
    char buf[4096];
    int n;
    while (raw.size() < 65536 && (n = SSL_read(ssl, buf, sizeof(buf))) > 0) {
        raw.append(buf, n);
        if (raw.find("\r\n\r\n") != std::string::npos) break;
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sockfd);
    SSL_CTX_free(ctx);

    if (raw.empty()) {
        result.error = "No response received over TLS.";
        return result;
    }

    parseHttpResponse(raw, result);
    result.finalUrl = url;
    return result;
}

HttpResult HttpAnalyzer::analyze(const std::string& url, int timeoutMs) {
    HttpResult result;
    result.url = url;

    std::string host, path;
    bool useSsl;
    int port;
    parseUrl(url, host, path, useSsl, port);

    if (useSsl) {
        return analyzeHttps(url, host, path, port, timeoutMs);
    }

    try {
        asio::io_context io;
        asio::ip::tcp::resolver resolver(io);
        auto endpoints = resolver.resolve(host, std::to_string(port));

        asio::ip::tcp::socket socket(io);

        asio::steady_timer timer(io);
        bool connected = false;
        bool timedOut = false;

        asio::async_connect(socket, endpoints, [&](const asio::error_code& ec, const asio::ip::tcp::endpoint&) {
            if (!ec) connected = true;
            else result.error = "Connection failed: " + ec.message();
        });

        timer.expires_after(std::chrono::milliseconds(timeoutMs));
        timer.async_wait([&](const asio::error_code& ec) {
            if (!ec && !connected) {
                timedOut = true;
                socket.close();
            }
        });

        io.run();

        if (timedOut) {
            result.error = "Connection timed out.";
            return result;
        }
        if (!connected) {
            return result;
        }

        std::string request = "GET " + path + " HTTP/1.1\r\n";
        request += "Host: " + host + "\r\n";
        request += "User-Agent: ReconX/1.0\r\n";
        request += "Accept: */*\r\n";
        request += "Connection: close\r\n\r\n";

        asio::write(socket, asio::buffer(request));

        asio::streambuf buffer;
        asio::read_until(socket, buffer, "\r\n\r\n");

        std::istream responseStream(&buffer);
        std::string httpVersion;
        responseStream >> httpVersion;
        responseStream >> result.statusCode;
        std::getline(responseStream, result.statusText);

        std::string header;
        while (std::getline(responseStream, header) && header != "\r") {
            if (!header.empty() && header.back() == '\r') header.pop_back();

            size_t colonPos = header.find(':');
            if (colonPos != std::string::npos) {
                std::string key = header.substr(0, colonPos);
                std::string value = header.substr(colonPos + 1);
                if (!value.empty() && value[0] == ' ') value = value.substr(1);

                result.headers.push_back({key, value});

                if (key == "Server") result.serverHeader = value;
                if (key == "Location") result.redirects.push_back(value);
            }
        }

        result.finalUrl = url;

    } catch (const std::exception& e) {
        result.error = e.what();
    }

    return result;
}

} // namespace reconx
