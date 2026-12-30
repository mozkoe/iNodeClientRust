// In-process adapter for OpenVPN 3 Core. The Rust caller owns the control
// channel and the routing lifetime. Core owns each successfully handed-off fd.
#include <openvpn/io/io.hpp>
#include <client/ovpncli.hpp>
#define OPENVPN_LOG_CLASS openvpn::ClientAPI::LogReceiver
#define OPENVPN_LOG_INFO openvpn::ClientAPI::LogInfo
#include <openvpn/log/logthread.hpp>
#include <openvpn/addr/addrpair.hpp>
#include <openvpn/client/cliconstants.hpp>
#include <openvpn/common/options.hpp>
#include <openssl/crypto.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string_view>
#include <unordered_set>
#include <unistd.h>

namespace {
namespace API = openvpn::ClientAPI;
using Event = void (*)(void *, const char *);
using Device = int (*)(void *, const char *, const char *, int, const char *);
using Stopped = int (*)(void *);
using Woken = int (*)(void *);

bool transport(const std::string &s) {
    return s == "udp" || s == "udp4" || s == "tcp" || s == "tcp4"
        || s == "tcp-client" || s == "tcp4-client";
}

bool algorithm(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return !value.empty() && value.find("none") == std::string::npos
        && value.find("null") == std::string::npos && value.find("@seclevel") == std::string::npos;
}

// Parse with the very same tokenizer as Core. Only a self-contained client
// profile is accepted; no file merger, executable hooks, or inline credentials.
bool configure(const char *input, API::Config &config) {
    using namespace openvpn::ProfileParseLimits;
    if (!input || strnlen(input, MAX_PROFILE_SIZE + 1) > MAX_PROFILE_SIZE)
        return false;
    config.content = input;
    openvpn::OptionList opts;
    openvpn::OptionList::Limits limits("profile too large", MAX_PROFILE_SIZE, OPT_OVERHEAD,
                                       TERM_OVERHEAD, MAX_LINE_SIZE, MAX_DIRECTIVE_SIZE);
    opts.parse_from_config(config.content, &limits);
    const auto count = opts.size();
    opts.parse_meta_from_config(config.content, "OVPN_ACCESS_SERVER", &limits);
    if (count != opts.size())
        return false;

    static const std::unordered_set<std::string> material = {
        "ca", "cert", "key", "extra-certs", "tls-auth", "tls-crypt", "tls-crypt-v2", "crl-verify"
    };
    static const std::unordered_set<std::string> other = {
        "tls-client", "pull", "nobind", "bind", "persist-key", "persist-tun", "resolv-retry",
        "port", "remote-random", "connect-retry", "connect-retry-max",
        "connect-timeout", "server-poll-timeout", "keepalive", "ping", "ping-restart",
        "explicit-exit-notify", "mute", "verb", "mute-replay-warnings", "fast-io",
        "sndbuf", "rcvbuf", "tun-mtu", "mssfix", "auth-nocache", "auth-retry",
        "reneg-sec", "key-direction", "tls-timeout", "hand-window", "socket-flags",
        "link-mtu", "tcp-nodelay", "float", "ping-exit", "remote-random-hostname",
        "route-nopull", "route-metric", "topology", "ifconfig", "route-gateway"
    };
    std::unordered_set<std::string> seen;
    for (const auto &o : opts) {
        const auto &key = o.ref(0);
        if (!seen.insert(key).second && key != "remote" && key != "route")
            return false;
        if (material.count(key)) {
            if (!o.meta() || o.size() != 2 || o.ref(1).empty())
                return false;
        } else if (o.meta()) {
            return false;
        } else if (key == "client" || key == "auth-user-pass") {
            if (o.size() != 1)
                return false;
        } else if (key == "dev" || key == "dev-type") {
            if (o.size() != 2 || o.ref(1) != "tun")
                return false;
        } else if (key == "remote") {
            if (o.size() < 2 || o.size() > 4 || o.ref(1).empty()
                || o.ref(1).find(':') != std::string::npos
                || (o.size() == 4 && !transport(o.ref(3))))
                return false;
        } else if (key == "proto") {
            if (o.size() != 2 || !transport(o.ref(1)))
                return false;
        } else if (key == "remote-cert-tls") {
            if (o.size() != 2 || o.ref(1) != "server")
                return false;
        } else if (key == "verify-x509-name") {
            if (o.size() < 2 || o.size() > 3 || o.ref(1).empty()
                || (o.size() == 3 && o.ref(2) != "subject" && o.ref(2) != "name"))
                return false;
        } else if (key == "auth" || key == "cipher" || key == "data-ciphers"
                   || key == "data-ciphers-fallback" || key == "ncp-ciphers"
                   || key == "tls-cipher" || key == "tls-ciphersuites") {
            if (o.size() != 2 || !algorithm(o.ref(1)))
                return false;
        } else if (key == "tls-version-min" || key == "tls-version-max") {
            if (o.size() != 2 || (o.ref(1) != "1.2" && o.ref(1) != "1.3"))
                return false;
        } else if (key == "route") {
            if (o.size() < 2 || o.size() > 5 || (o.size() > 3 && o.ref(3) != "vpn_gateway"))
                return false;
            const auto route = openvpn::IP::AddrMaskPair::from_string(
                o.get(1, 256), o.get_optional(2, 256), "route");
            if (route.version() != openvpn::IP::Addr::V4 || !route.is_canonical()
                || route.netmask.prefix_len() < 2)
                return false;
        } else if (!other.count(key)) {
            return false;
        }
    }
    if (!seen.count("client") || !seen.count("dev") || !seen.count("remote")
        || !seen.count("remote-cert-tls") || !seen.count("ca")
        || seen.count("cert") != seen.count("key")
        || (!seen.count("cert") && !seen.count("auth-user-pass")))
        return false;
    config.disableClientCert = !seen.count("cert");
    config.tlsVersionMinOverride = "tls_1_2";
    config.protoVersionOverride = 4;
    config.dco = false;
    config.tunPersist = false;
    config.retryOnAuthFailed = false;
    config.compressionMode = "no";
    config.clockTickMS = 200;
    return true;
}

struct Client final : API::OpenVPNClient {
    void *ctx;
    Event emit;
    Device device;
    Stopped stopped;
    Woken woken;
    bool reconnectEnabled;
    bool connectedOnce = false;
    bool ready = false;
    bool cancelled = false;
    bool unsupported = false;
    const char *failure = nullptr;
    std::string remote, address, routes;
    int prefix = 0;

    Client(void *ctx, Event emit, Device device, Stopped stopped, Woken woken, bool reconnect)
        : ctx(ctx), emit(emit), device(device), stopped(stopped), woken(woken),
          reconnectEnabled(reconnect) {}

    // Core callbacks and the Rust hooks run on the connect() thread. No
    // foreign thread or pending callback outlives the caller's context.
    bool stopping() {
        if (!cancelled && stopped && stopped(ctx)) {
            cancelled = true;
            stop();
        }
        return cancelled;
    }
    void clock_tick() override {
        if (stopping())
            return;
        if (failure) {
            stop();
            return;
        }
        if (woken && woken(ctx) && connectedOnce && reconnectEnabled) {
            reconnect(0);
        }
    }
    void fail(const char *code) {
        if (!failure && !cancelled) {
            failure = code;
            stop();
        }
    }
    void event(const API::Event &ev) override {
        if (failure || stopping())
            return;
        const std::string_view id = ev.name;
        if (id == "CONNECTED") {
            if (!ready)
                return fail("DEVICE");
            connectedOnce = true;
            emit(ctx, "ONLINE");
        } else if (id == "CONNECTING" || id == "AUTH_PENDING") {
            emit(ctx, "AUTHENTICATING");
        } else if (id == "RECONNECTING" || id == "TRANSPORT_ERROR"
                   || id == "TUN_ERROR" || id == "CLIENT_RESTART") {
            if (connectedOnce && !reconnectEnabled)
                return fail("LOST");
            emit(ctx, "RECONNECTING");
        } else if (id == "AUTH_FAILED" || id == "NEED_CREDS" || id == "SESSION_EXPIRED"
                   || id == "DYNAMIC_CHALLENGE") {
            fail("AUTH");
        } else if (id == "CERT_VERIFY_FAIL" || id.substr(0, 4) == "TLS_" || id.substr(0, 4) == "SSL_") {
            fail("TRUST");
        } else if (id.substr(0, 4) == "TUN_") {
            fail(unsupported ? "UNSUPPORTED" : "DEVICE");
        } else if (id == "CLIENT_SETUP" || id == "UNSUPPORTED_FEATURE" || id == "COMPRESS_ERROR") {
            fail("UNSUPPORTED");
        } else if (ev.fatal) {
            fail(connectedOnce ? "LOST" : "NETWORK");
        }
    }
    void log(const API::LogInfo &) override {}
    void acc_event(const API::AppCustomControlMessageEvent &) override {}
    bool pause_on_connection_timeout() override { return false; }
    void external_pki_cert_request(API::ExternalPKICertRequest &r) override { r.error = true; }
    void external_pki_sign_request(API::ExternalPKISignRequest &r) override { r.error = true; }

    // Core may catch individual invalid route callbacks and continue building.
    // Latch the refusal so a partially applied route set can never go online.
    bool accept(bool ok) {
        if (!ok)
            unsupported = true;
        return ok;
    }
    bool tun_builder_new() override {
        ready = false;
        unsupported = false;
        address.clear();
        remote.clear();
        routes.clear();
        prefix = 0;
        return !failure && !stopping();
    }
    bool tun_builder_set_layer(int layer) override { return accept(layer == 3); }
    bool tun_builder_set_session_name(const std::string &) override { return true; }
    bool tun_builder_set_mtu(int mtu) override { return accept(mtu >= 576); }
    bool tun_builder_set_remote_address(const std::string &ip, bool v6) override {
        remote = ip;
        return accept(!v6 && !ip.empty());
    }
    bool tun_builder_add_address(const std::string &ip, int bits, const std::string &,
                                 bool v6, bool) override {
        if (!accept(!v6 && address.empty() && bits > 0 && bits <= 32))
            return false;
        address = ip;
        prefix = bits;
        return true;
    }
    bool tun_builder_reroute_gw(bool v4, bool v6, unsigned) override { return accept(!v4 && !v6); }
    bool tun_builder_add_route(const std::string &ip, int bits, int, bool v6) override {
        if (!accept(!v6 && bits >= 2 && bits <= 32))
            return false;
        if (!routes.empty())
            routes += ',';
        routes += ip + "/" + std::to_string(bits);
        return true;
    }
    bool tun_builder_exclude_route(const std::string &, int, int, bool) override {
        return accept(false);
    }
    // DNS stays under macOS control. Do not install pushed resolvers.
    bool tun_builder_set_dns_options(const openvpn::DnsOptions &) override { return true; }
    int tun_builder_establish() override {
        if (failure || stopping())
            return -1;
        if (unsupported || address.empty() || remote.empty()) {
            fail("UNSUPPORTED");
            return -1;
        }
        emit(ctx, "CONFIGURING");
        const int fd = device(ctx, remote.c_str(), address.c_str(), prefix, routes.c_str());
        if (stopping()) {
            if (fd >= 0)
                close(fd);
            return -1;
        }
        if (fd < 0) {
            fail("DEVICE");
            return -1;
        }
        ready = true;
        return fd;
    }
    void tun_builder_teardown(bool) override { ready = false; }
};

bool evaluate(API::OpenVPNClient &client, API::Config &config, API::EvalConfig &eval,
              const char *input) {
    if (!configure(input, config))
        return false;
    eval = client.eval_config(config);
    return !eval.error && !eval.privateKeyPasswordRequired && !eval.vpnCa.empty()
        && eval.staticChallenge.empty();
}
} // namespace

extern "C" int inode_openvpn_eval(const char *config) {
    try {
        API::Config settings;
        API::EvalConfig result;
        Client client(nullptr, nullptr, nullptr, nullptr, nullptr, false);
        return evaluate(client, settings, result, config) ? 0 : 1;
    } catch (...) {
        return 1;
    }
}

extern "C" int inode_openvpn(const char *config, const char *username, const char *password,
                             int reconnect, void *ctx, Event emit, Device device, Stopped stopped,
                             Woken woken) {
    if (!emit || !device || !stopped)
        return 1;
    try {
        if (stopped(ctx))
            return 0;
        Client client(ctx, emit, device, stopped, woken, reconnect != 0);
        API::Config settings;
        settings.connTimeout = reconnect ? 0 : 30;
        API::EvalConfig result;
        if (!evaluate(client, settings, result, config)) {
            emit(ctx, "UNSUPPORTED");
            return 1;
        }
        if (!result.autologin) {
            if (!username || !*username || !password || !*password) {
                emit(ctx, "AUTH");
                return 1;
            }
            API::ProvideCreds credentials;
            credentials.username = username;
            credentials.password = password;
            const auto status = client.provide_creds(credentials);
            OPENSSL_cleanse(credentials.password.data(), credentials.password.size());
            if (status.error) {
                emit(ctx, "AUTH");
                return 1;
            }
        }
        if (stopped(ctx))
            return 0;
        emit(ctx, "CONNECTING");
        const auto status = client.connect();
        if (client.cancelled || stopped(ctx)
            || (client.connectedOnce && !client.failure && !status.error)) {
            emit(ctx, "CLOSING");
            return 0;
        }
        emit(ctx, client.failure ? client.failure :
             (status.error ? "UNSUPPORTED" : (client.connectedOnce ? "LOST" : "NETWORK")));
        return 1;
    } catch (...) {
        emit(ctx, "UNSUPPORTED");
        return 1;
    }
}
