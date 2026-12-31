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
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>
#include <unistd.h>

extern "C" {
struct InodeOpenVPNOptions {
    const char *config;
    const char *username;
    const char *password;
    const char *private_key_password;
    const char *otp;
    const char *proto_override;
    const char *tls_cert_profile;
    const char *proxy_host;
    const char *proxy_port;
    const char *proxy_username;
    const char *proxy_password;
    const char *pkcs12_base64;
    int reconnect;
    int connect_timeout;
    int enable_legacy_algorithms;
    int disable_server_cert_verify;
};
}

namespace {
namespace API = openvpn::ClientAPI;
using Event = void (*)(void *, const char *);
using Device = int (*)(void *, const char *, const char *, int, const char *);
using Stopped = int (*)(void *);
using Woken = int (*)(void *);

constexpr size_t MAX_PKCS12_BYTES = 128 * 1024;
constexpr size_t MAX_PKCS12_B64 = 180 * 1024;

void cleanse_string(std::string &s) {
    if (!s.empty()) {
        OPENSSL_cleanse(s.data(), s.size());
        s.clear();
    }
}

struct ScopedStringCleanse {
    std::string &value;
    explicit ScopedStringCleanse(std::string &s) : value(s) {}
    ~ScopedStringCleanse() { cleanse_string(value); }
    ScopedStringCleanse(const ScopedStringCleanse &) = delete;
    ScopedStringCleanse &operator=(const ScopedStringCleanse &) = delete;
};

struct ScopedLegacyProviders {
    OSSL_PROVIDER *legacy = nullptr;
    OSSL_PROVIDER *def = nullptr;
    explicit ScopedLegacyProviders(bool enable) {
        if (enable) {
            def = OSSL_PROVIDER_load(nullptr, "default");
            legacy = OSSL_PROVIDER_load(nullptr, "legacy");
        }
    }
    ~ScopedLegacyProviders() {
        if (legacy) OSSL_PROVIDER_unload(legacy);
        if (def) OSSL_PROVIDER_unload(def);
    }
    ScopedLegacyProviders(const ScopedLegacyProviders &) = delete;
    ScopedLegacyProviders &operator=(const ScopedLegacyProviders &) = delete;
};

void cleanse_bytes(std::vector<unsigned char> &v) {
    if (!v.empty()) {
        OPENSSL_cleanse(v.data(), v.size());
        v.clear();
    }
}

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

bool valid_uv_key(const std::string &key) {
    if (key.size() < 4 || key.size() > 64 || key.rfind("UV_", 0) != 0)
        return false;
    for (unsigned char c : key) {
        if (!(std::isalnum(c) || c == '_'))
            return false;
    }
    return true;
}

bool valid_peer_fingerprint(const std::string &fp) {
    // 32 colon-separated hex byte pairs: AA:BB:... (95 chars)
    if (fp.size() != 95)
        return false;
    for (size_t i = 0; i < fp.size(); ++i) {
        if ((i % 3) == 2) {
            if (fp[i] != ':')
                return false;
        } else if (!std::isxdigit(static_cast<unsigned char>(fp[i]))) {
            return false;
        }
    }
    return true;
}

bool valid_positive_int(const std::string &s, unsigned int max_value) {
    if (s.empty() || s.size() > 7)
        return false;
    unsigned int val = 0;
    for (unsigned char c : s) {
        if (!std::isdigit(c))
            return false;
        val = val * 10 + (c - '0');
    }
    return val >= 1 && val <= max_value;
}

bool valid_host_token(const std::string &host) {
    if (host.empty() || host.size() > 253 || host.find(':') != std::string::npos)
        return false;
    for (unsigned char c : host) {
        if (!(std::isalnum(c) || c == '.' || c == '-'))
            return false;
    }
    return true;
}

bool valid_port_token(const std::string &port) {
    if (port.empty() || port.size() > 5)
        return false;
    unsigned int value = 0;
    for (unsigned char c : port) {
        if (!std::isdigit(c))
            return false;
        value = value * 10 + (c - '0');
    }
    return value >= 1 && value <= 65535;
}

bool validate_remote_option(const openvpn::Option &o) {
    if (o.size() < 2 || o.size() > 4 || !valid_host_token(o.ref(1)))
        return false;
    if (o.size() >= 3 && !valid_port_token(o.ref(2)))
        return false;
    if (o.size() == 4 && !transport(o.ref(3)))
        return false;
    return true;
}

bool validate_connection_block(const std::string &body, bool &has_remote) {
    using namespace openvpn::ProfileParseLimits;
    if (body.empty() || body.size() > 16384)
        return false;
    openvpn::OptionList opts;
    openvpn::OptionList::Limits limits("connection block too large", 16384, OPT_OVERHEAD,
                                       TERM_OVERHEAD, MAX_LINE_SIZE, MAX_DIRECTIVE_SIZE);
    opts.parse_from_config(body, &limits);
    static const std::unordered_set<std::string> allowed_conn = {
        "nobind", "bind", "port", "connect-retry", "connect-retry-max",
        "connect-timeout", "server-poll-timeout", "explicit-exit-notify", "float",
        "mssfix", "tun-mtu", "link-mtu", "sndbuf", "rcvbuf", "socket-flags",
        "fast-io", "tcp-nodelay", "tls-timeout", "hand-window", "key-direction"
    };
    bool block_has_remote = false;
    for (const auto &o : opts) {
        if (o.meta())
            return false;
        const auto &key = o.ref(0);
        if (key == "remote") {
            if (!validate_remote_option(o))
                return false;
            block_has_remote = true;
            has_remote = true;
        } else if (key == "proto") {
            if (o.size() != 2 || !transport(o.ref(1)))
                return false;
        } else if (key == "port") {
            if (o.size() != 2 || !valid_port_token(o.ref(1)))
                return false;
        } else if (!allowed_conn.count(key)) {
            return false;
        }
    }
    return block_has_remote;
}

bool decode_base64(const char *input, std::vector<unsigned char> &out) {
    if (!input)
        return false;
    const size_t len = strnlen(input, MAX_PKCS12_B64 + 1);
    if (len == 0 || len > MAX_PKCS12_B64)
        return false;
    std::string cleaned;
    cleaned.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = static_cast<unsigned char>(input[i]);
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t')
            continue;
        if (!std::isalnum(c) && c != '+' && c != '/' && c != '=')
            return false;
        cleaned.push_back(static_cast<char>(c));
    }
    if (cleaned.empty() || (cleaned.size() % 4) != 0)
        return false;
    size_t pad = 0;
    if (cleaned.back() == '=') {
        ++pad;
        if (cleaned.size() >= 2 && cleaned[cleaned.size() - 2] == '=')
            ++pad;
    }
    out.assign((cleaned.size() / 4) * 3, 0);
    const int decoded = EVP_DecodeBlock(out.data(),
                                        reinterpret_cast<const unsigned char *>(cleaned.data()),
                                        static_cast<int>(cleaned.size()));
    cleanse_string(cleaned);
    if (decoded < 0 || static_cast<size_t>(decoded) < pad) {
        cleanse_bytes(out);
        return false;
    }
    out.resize(static_cast<size_t>(decoded) - pad);
    if (out.empty() || out.size() > MAX_PKCS12_BYTES) {
        cleanse_bytes(out);
        return false;
    }
    return true;
}

bool bio_to_string(BIO *bio, std::string &out) {
    char *data = nullptr;
    const long len = BIO_get_mem_data(bio, &data);
    if (len <= 0 || !data)
        return false;
    out.assign(data, static_cast<size_t>(len));
    return true;
}

enum class Pkcs12Status {
    Ok,
    InvalidFormat,
    BadPassword,
};

Pkcs12Status unpack_pkcs12_into_config(const char *pkcs12_b64, const char *password,
                                       bool check_only, std::string &config_content) {
    std::vector<unsigned char> der;
    if (!decode_base64(pkcs12_b64, der))
        return Pkcs12Status::InvalidFormat;
    const unsigned char *ptr = der.data();
    PKCS12 *p12 = d2i_PKCS12(nullptr, &ptr, static_cast<long>(der.size()));
    const bool exact_consume = p12 && (ptr == der.data() + der.size());
    cleanse_bytes(der);
    if (!exact_consume) {
        if (p12)
            PKCS12_free(p12);
        return Pkcs12Status::InvalidFormat;
    }
    const char *pass = password ? password : "";
    if (check_only && !*pass) {
        // Structure is valid PKCS#12; passphrase will be verified at connect time.
        PKCS12_free(p12);
        return Pkcs12Status::Ok;
    }
    EVP_PKEY *pkey = nullptr;
    X509 *cert = nullptr;
    STACK_OF(X509) *ca_stack = nullptr;
    const int ok = PKCS12_parse(p12, pass, &pkey, &cert, &ca_stack);
    PKCS12_free(p12);
    if (ok != 1 || !pkey || !cert) {
        if (pkey) EVP_PKEY_free(pkey);
        if (cert) X509_free(cert);
        if (ca_stack) sk_X509_pop_free(ca_stack, X509_free);
        return Pkcs12Status::BadPassword;
    }

    std::string cert_pem;
    std::string key_pem;
    std::string ca_pem;
    ScopedStringCleanse guard_cert(cert_pem);
    ScopedStringCleanse guard_key(key_pem);
    ScopedStringCleanse guard_ca(ca_pem);

    BIO *cert_bio = BIO_new(BIO_s_mem());
    BIO *key_bio = BIO_new(BIO_s_mem());
    const bool wrote_cert = cert_bio && PEM_write_bio_X509(cert_bio, cert) == 1
        && bio_to_string(cert_bio, cert_pem);
    const bool wrote_key = key_bio
        && PEM_write_bio_PKCS8PrivateKey(key_bio, pkey, nullptr, nullptr, 0, nullptr, nullptr) == 1
        && bio_to_string(key_bio, key_pem);
    if (cert_bio) BIO_free(cert_bio);
    if (key_bio) {
        char *raw = nullptr;
        long raw_len = BIO_get_mem_data(key_bio, &raw);
        if (raw && raw_len > 0)
            OPENSSL_cleanse(raw, static_cast<size_t>(raw_len));
        BIO_free(key_bio);
    }

    if (ca_stack && config_content.find("<ca>") == std::string::npos) {
        BIO *ca_bio = BIO_new(BIO_s_mem());
        if (ca_bio) {
            const int n = sk_X509_num(ca_stack);
            for (int i = 0; i < n; ++i) {
                X509 *ca_cert = sk_X509_value(ca_stack, i);
                if (ca_cert)
                    PEM_write_bio_X509(ca_bio, ca_cert);
            }
            bio_to_string(ca_bio, ca_pem);
            BIO_free(ca_bio);
        }
    }

    EVP_PKEY_free(pkey);
    X509_free(cert);
    if (ca_stack) sk_X509_pop_free(ca_stack, X509_free);

    if (!wrote_cert || !wrote_key) {
        return Pkcs12Status::InvalidFormat;
    }

    const size_t extra = ca_pem.size() + cert_pem.size() + key_pem.size() + 64;
    std::string combined;
    combined.reserve(config_content.size() + extra);
    combined.append(config_content);
    if (!combined.empty() && combined.back() != '\n')
        combined.push_back('\n');
    if (!ca_pem.empty()) {
        combined += "<ca>\n";
        combined += ca_pem;
        if (combined.back() != '\n')
            combined.push_back('\n');
        combined += "</ca>\n";
    }
    combined += "<cert>\n";
    combined += cert_pem;
    if (combined.back() != '\n')
        combined.push_back('\n');
    combined += "</cert>\n<key>\n";
    combined += key_pem;
    if (combined.back() != '\n')
        combined.push_back('\n');
    combined += "</key>\n";
    cleanse_string(config_content);
    config_content.swap(combined);
    cleanse_string(combined);
    return Pkcs12Status::Ok;
}

bool verify_encrypted_pem_key(const std::string &key_pem, const std::string &passphrase) {
    if (key_pem.empty())
        return true;
    BIO *bio = BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()));
    if (!bio)
        return false;
    auto cb = [](char *buf, int size, int, void *userdata) -> int {
        const auto *pw = static_cast<const std::string *>(userdata);
        if (!pw || size <= 0)
            return 0;
        const int copy_len = std::min(size, static_cast<int>(pw->size()));
        std::memcpy(buf, pw->data(), static_cast<size_t>(copy_len));
        return copy_len;
    };
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, nullptr, cb,
                                             const_cast<std::string *>(&passphrase));
    BIO_free(bio);
    if (!pkey)
        return false;
    EVP_PKEY_free(pkey);
    return true;
}

struct ConfigureResult {
    bool ok = false;
    bool has_peer_fingerprint = false;
    std::string inline_key_pem;
};

// Parse with the very same tokenizer as Core. Only a self-contained client
// profile is accepted; no file merger, executable hooks, or inline credentials.
ConfigureResult configure(const std::string &input, const InodeOpenVPNOptions &opts_in,
                          bool allow_missing_cert_for_p12_check, API::Config &config) {
    ConfigureResult res;
    using namespace openvpn::ProfileParseLimits;
    if (input.empty() || input.size() > MAX_PROFILE_SIZE)
        return res;
    config.content = input;
    openvpn::OptionList opts;
    openvpn::OptionList::Limits limits("profile too large", MAX_PROFILE_SIZE, OPT_OVERHEAD,
                                       TERM_OVERHEAD, MAX_LINE_SIZE, MAX_DIRECTIVE_SIZE);
    opts.parse_from_config(config.content, &limits);
    const auto count = opts.size();
    opts.parse_meta_from_config(config.content, "OVPN_ACCESS_SERVER", &limits);
    if (count != opts.size())
        return res;

    static const std::unordered_set<std::string> material = {
        "ca", "cert", "key", "extra-certs", "tls-auth", "tls-crypt", "tls-crypt-v2", "crl-verify"
    };
    static const std::unordered_set<std::string> other = {
        "tls-client", "pull", "nobind", "bind", "persist-key", "persist-tun",
        "persist-remote-ip", "persist-local-ip", "resolv-retry", "port",
        "remote-random", "remote-random-hostname", "connect-retry", "connect-retry-max",
        "connect-timeout", "server-poll-timeout", "keepalive", "ping", "ping-restart",
        "ping-exit", "explicit-exit-notify", "mute", "verb", "mute-replay-warnings",
        "fast-io", "sndbuf", "rcvbuf", "tun-mtu", "link-mtu", "mssfix",
        "auth-nocache", "auth-retry", "reneg-sec", "reneg-bytes", "reneg-pkts",
        "key-direction", "tls-timeout", "hand-window", "socket-flags", "tcp-nodelay",
        "float", "route-nopull", "route-metric", "route-delay", "topology",
        "ifconfig", "ifconfig-nowarn", "route-gateway", "block-outside-dns",
        "disable-occ", "opt-verify", "remap-usr1", "suppress-timestamps",
        "replay-window", "passtos", "tls-exit", "push-peer-info"
    };
    std::unordered_set<std::string> seen;
    bool has_remote = false;
    for (const auto &o : opts) {
        const auto &key = o.ref(0);
        const bool repeatable = (key == "remote" || key == "route" || key == "connection"
                                 || key == "dhcp-option" || key == "setenv");
        if (!seen.insert(key).second && !repeatable)
            return res;
        if (key == "connection") {
            if (!o.meta() || o.size() != 2 || !validate_connection_block(o.ref(1), has_remote))
                return res;
        } else if (material.count(key)) {
            if (!o.meta() || o.size() != 2 || o.ref(1).empty())
                return res;
            if (key == "key")
                res.inline_key_pem = o.ref(1);
        } else if (o.meta()) {
            return res;
        } else if (key == "client" || key == "auth-user-pass") {
            if (o.size() != 1)
                return res;
        } else if (key == "dev" || key == "dev-type") {
            if (o.size() != 2 || o.ref(1) != "tun")
                return res;
        } else if (key == "remote") {
            if (!validate_remote_option(o))
                return res;
            has_remote = true;
        } else if (key == "proto") {
            if (o.size() != 2 || !transport(o.ref(1)))
                return res;
        } else if (key == "remote-cert-tls" || key == "ns-cert-type") {
            if (o.size() != 2 || o.ref(1) != "server")
                return res;
        } else if (key == "verify-x509-name") {
            if (o.size() < 2 || o.size() > 3 || o.ref(1).empty()
                || (o.size() == 3 && o.ref(2) != "subject" && o.ref(2) != "name"
                    && o.ref(2) != "name-prefix"))
                return res;
        } else if (key == "auth" || key == "cipher" || key == "data-ciphers"
                   || key == "data-ciphers-fallback" || key == "ncp-ciphers"
                   || key == "tls-cipher" || key == "tls-ciphersuites") {
            if (o.size() != 2 || !algorithm(o.ref(1)))
                return res;
        } else if (key == "tls-version-min" || key == "tls-version-max") {
            const bool valid_version = o.size() >= 2
                && (o.ref(1) == "1.0" || o.ref(1) == "1.1"
                    || o.ref(1) == "1.2" || o.ref(1) == "1.3");
            const bool valid_args = o.size() == 2
                || (key == "tls-version-min" && o.size() == 3 && o.ref(2) == "or-highest");
            if (!valid_version || !valid_args)
                return res;
        } else if (key == "tls-cert-profile") {
            if (o.size() != 2 || (o.ref(1) != "legacy" && o.ref(1) != "preferred"
                                  && o.ref(1) != "suiteb"))
                return res;
        } else if (key == "comp-lzo" || key == "allow-compression") {
            if (o.size() != 2 || o.ref(1) != "no")
                return res;
        } else if (key == "compress") {
            if (!(o.size() == 1 || (o.size() == 2
                                    && (o.ref(1) == "stub" || o.ref(1) == "stub-v2"
                                        || o.ref(1) == "migrate"))))
                return res;
        } else if (key == "dhcp-option") {
            if (o.size() < 2 || o.size() > 4)
                return res;
        } else if (key == "setenv") {
            const bool client_cert_zero = (o.size() == 3 && o.ref(1) == "CLIENT_CERT"
                                           && o.ref(2) == "0");
            const bool block_dns = (o.size() == 3 && o.ref(1) == "opt"
                                    && o.ref(2) == "block-outside-dns");
            const bool user_var = (o.size() == 3 && valid_uv_key(o.ref(1))
                                   && !o.ref(2).empty() && o.ref(2).size() <= 256);
            if (!client_cert_zero && !block_dns && !user_var)
                return res;
        } else if (key == "max-routes") {
            if (o.size() != 2 || !valid_positive_int(o.ref(1), 100000))
                return res;
        } else if (key == "peer-fingerprint") {
            if (o.size() != 2 || !valid_peer_fingerprint(o.ref(1)))
                return res;
        } else if (key == "static-challenge") {
            if (o.size() != 3 || o.ref(1).empty() || o.ref(1).size() > 256
                || (o.ref(2) != "0" && o.ref(2) != "1"))
                return res;
        } else if (key == "route") {
            if (o.size() < 2 || o.size() > 5 || (o.size() > 3 && o.ref(3) != "vpn_gateway"))
                return res;
            const auto route = openvpn::IP::AddrMaskPair::from_string(
                o.get(1, 256), o.get_optional(2, 256), "route");
            if (route.version() != openvpn::IP::Addr::V4 || !route.is_canonical()
                || route.netmask.prefix_len() < 2)
                return res;
        } else if (!other.count(key)) {
            return res;
        }
    }
    if (!seen.count("client") || !seen.count("dev") || !has_remote)
        return res;
    res.has_peer_fingerprint = seen.count("peer-fingerprint") > 0;
    const bool skip_server_verify = opts_in.disable_server_cert_verify != 0;
    const bool has_server_trust = seen.count("ca") || res.has_peer_fingerprint
        || skip_server_verify;
    if (!allow_missing_cert_for_p12_check) {
        if (!has_server_trust || seen.count("cert") != seen.count("key")
            || (!seen.count("cert") && !seen.count("auth-user-pass")))
            return res;
    }

    if (opts_in.proto_override && *opts_in.proto_override) {
        std::string proto_ov(opts_in.proto_override);
        if (proto_ov != "tcp" && proto_ov != "udp")
            return res;
        config.protoOverride = proto_ov;
    }
    if (opts_in.tls_cert_profile && *opts_in.tls_cert_profile) {
        std::string cert_prof(opts_in.tls_cert_profile);
        if (cert_prof != "legacy" && cert_prof != "preferred" && cert_prof != "suiteb")
            return res;
        config.tlsCertProfileOverride = cert_prof;
    }
    if (opts_in.proxy_host && *opts_in.proxy_host) {
        std::string host(opts_in.proxy_host);
        std::string port(opts_in.proxy_port ? opts_in.proxy_port : "");
        if (!valid_host_token(host) || !valid_port_token(port))
            return res;
        config.proxyHost = host;
        config.proxyPort = port;
        if (opts_in.proxy_username && *opts_in.proxy_username) {
            config.proxyUsername = opts_in.proxy_username;
            config.proxyPassword = opts_in.proxy_password ? opts_in.proxy_password : "";
            config.proxyAllowCleartextAuth = true;
        }
    }
    if (opts_in.private_key_password && *opts_in.private_key_password) {
        config.privateKeyPassword = opts_in.private_key_password;
    }
    config.enableLegacyAlgorithms = opts_in.enable_legacy_algorithms != 0;
    config.enableNonPreferredDCAlgorithms = opts_in.enable_legacy_algorithms != 0;
    config.disableServerCertVerify = skip_server_verify;
    config.disableClientCert = !seen.count("cert");
    config.tlsVersionMinOverride = "";
    config.protoVersionOverride = 4;
    config.dco = false;
    config.tunPersist = false;
    config.retryOnAuthFailed = false;
    config.compressionMode = "no";
    config.clockTickMS = 200;
    res.ok = true;
    return res;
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
        } else if (id == "DYNAMIC_CHALLENGE") {
            fail("CHALLENGE");
        } else if (id == "AUTH_FAILED" || id == "NEED_CREDS" || id == "SESSION_EXPIRED") {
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
              const std::string &content, const InodeOpenVPNOptions &opts_in,
              bool allow_missing_cert_for_p12_check, std::string *inline_key_out = nullptr) {
    ConfigureResult parsed = configure(content, opts_in, allow_missing_cert_for_p12_check, config);
    ScopedStringCleanse guard_parsed_key(parsed.inline_key_pem);
    if (!parsed.ok)
        return false;
    if (inline_key_out)
        *inline_key_out = parsed.inline_key_pem;
    if (allow_missing_cert_for_p12_check) {
        // When checking a manual profile carrying an encrypted PKCS#12 without its
        // passphrase, validate syntax via configure() above without requiring <cert>.
        return true;
    }
    eval = client.eval_config(config);
    const bool has_trust = !eval.vpnCa.empty() || opts_in.disable_server_cert_verify != 0
        || parsed.has_peer_fingerprint;
    return !eval.error && has_trust;
}
} // namespace

extern "C" int inode_openvpn_eval(const InodeOpenVPNOptions *opts) {
    if (!opts || !opts->config)
        return 1;
    std::string content;
    ScopedStringCleanse guard_content(content);
    API::Config settings;
    ScopedStringCleanse guard_scontent(settings.content);
    ScopedStringCleanse guard_spkey(settings.privateKeyPassword);
    ScopedStringCleanse guard_sproxy(settings.proxyPassword);
    ScopedLegacyProviders legacy_providers(opts->enable_legacy_algorithms != 0);
    try {
        content = opts->config;
        const bool has_p12 = opts->pkcs12_base64 && *opts->pkcs12_base64;
        bool deferred_p12 = false;
        if (has_p12) {
            const char *pw = opts->private_key_password ? opts->private_key_password : "";
            deferred_p12 = !*pw;
            const auto st = unpack_pkcs12_into_config(opts->pkcs12_base64, pw, true, content);
            if (st != Pkcs12Status::Ok)
                return 1;
        }
        API::EvalConfig result;
        Client client(nullptr, nullptr, nullptr, nullptr, nullptr, false);
        const bool ok = evaluate(client, settings, result, content, *opts, deferred_p12);
        return ok ? 0 : 1;
    } catch (...) {
        return 1;
    }
}

extern "C" int inode_openvpn(const InodeOpenVPNOptions *opts, void *ctx, Event emit, Device device,
                             Stopped stopped, Woken woken) {
    if (!opts || !opts->config || !emit || !device || !stopped)
        return 1;
    std::string content;
    ScopedStringCleanse guard_content(content);
    std::string inline_key_pem;
    ScopedStringCleanse guard_inline_key(inline_key_pem);
    API::Config settings;
    ScopedStringCleanse guard_scontent(settings.content);
    ScopedStringCleanse guard_spkey(settings.privateKeyPassword);
    ScopedStringCleanse guard_sproxy(settings.proxyPassword);
    ScopedLegacyProviders legacy_providers(opts->enable_legacy_algorithms != 0);
    try {
        if (stopped(ctx))
            return 0;
        content = opts->config;
        const bool has_p12 = opts->pkcs12_base64 && *opts->pkcs12_base64;
        if (has_p12) {
            const char *pw = opts->private_key_password ? opts->private_key_password : "";
            const auto st = unpack_pkcs12_into_config(opts->pkcs12_base64, pw, false, content);
            if (st == Pkcs12Status::BadPassword) {
                emit(ctx, "KEY_PASS");
                return 1;
            }
            if (st != Pkcs12Status::Ok) {
                emit(ctx, "UNSUPPORTED");
                return 1;
            }
        }
        Client client(ctx, emit, device, stopped, woken, opts->reconnect != 0);
        if (opts->connect_timeout >= 5 && opts->connect_timeout <= 300) {
            settings.connTimeout = opts->connect_timeout;
        } else {
            settings.connTimeout = opts->reconnect ? 0 : 30;
        }
        API::EvalConfig result;
        const bool ok = evaluate(client, settings, result, content, *opts, false, &inline_key_pem);
        if (!ok) {
            emit(ctx, "UNSUPPORTED");
            return 1;
        }
        if (result.privateKeyPasswordRequired) {
            std::string key_pw = opts->private_key_password ? opts->private_key_password : "";
            ScopedStringCleanse guard_key_pw(key_pw);
            const bool valid_key = !key_pw.empty()
                && verify_encrypted_pem_key(inline_key_pem, key_pw);
            if (!valid_key) {
                emit(ctx, "KEY_PASS");
                return 1;
            }
        }
        cleanse_string(inline_key_pem);
        const bool needs_static_challenge = !result.staticChallenge.empty();
        if (!result.autologin || needs_static_challenge) {
            if (!result.autologin
                && (!opts->username || !*opts->username || !opts->password || !*opts->password)) {
                emit(ctx, "AUTH");
                return 1;
            }
            if (needs_static_challenge && (!opts->otp || !*opts->otp)) {
                emit(ctx, "CHALLENGE");
                return 1;
            }
            API::ProvideCreds credentials;
            ScopedStringCleanse guard_cpass(credentials.password);
            ScopedStringCleanse guard_cresp(credentials.response);
            if (opts->username)
                credentials.username = opts->username;
            if (opts->password)
                credentials.password = opts->password;
            if (needs_static_challenge && opts->otp)
                credentials.response = opts->otp;
            const auto status = client.provide_creds(credentials);
            if (status.error) {
                emit(ctx, "AUTH");
                return 1;
            }
        }
        cleanse_string(settings.content);
        cleanse_string(settings.privateKeyPassword);
        cleanse_string(settings.proxyPassword);
        cleanse_string(content);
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
