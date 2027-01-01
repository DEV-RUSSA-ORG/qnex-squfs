// SPDX-License-Identifier: GPL-3.0
// SQUFS REST gateway (Stage 5, task b): HTTP/JSON over the CLI semantics of
// `squfs` (mkimg/namespace/write/read/verify/probe/snapshot/teleport/rep).
// Embedded mini-server: POSIX sockets + hand-rolled HTTP/1.1 (no external
// dependencies, no threads library beyond std::thread). Thread-per-connection
// with per-volume serialization; a single in-process dispatch entry
// (RestServer::handle) is exposed so the contract is testable without sockets.
//
// Resource map (v1):
//   POST   /v1/volumes                 {name,size,label}            -> mkimg
//   GET    /v1/volumes                 list volumes known to the gateway
//   GET    /v1/volumes/{name}          verify report (VerifyReport::to_json)
//   POST   /v1/volumes/{name}/namespace  {op:create|mkdir|link|unlink|
//                                        rename|truncate,path,...}
//   GET    /v1/volumes/{name}/namespace?op=ls|stat&path=/...
//   PUT    /v1/volumes/{name}/raw?offset=&len=     body = bytes (CLI write)
//   GET    /v1/volumes/{name}/raw?offset=&len=     body = bytes (CLI read)
//   GET    /v1/snapshots?volume={name}             snapshot list (newest first)
//   POST   /v1/snapshots  {volume,name}            snapshot create
//   DELETE /v1/snapshots/{snap}?volume={name}      snapshot rm (explicit only)
//   POST   /v1/snapshots/{snap}?volume={name}  {op:rollback}  rollback
//   GET    /v1/probe?volume={name}|&system=1       probe matrix (image/system)
//   POST   /v1/teleport {op:export,volume} -> {manifest_b64,digest_hex,...}
//          or {op:import,volume,manifest_b64}
//   GET    /v1/rep                     group status (members/quorum/epoch)
//   POST   /v1/rep  {op:configure|join|leave|epoch_next|epoch_bump_term,...}
#pragma once
#include "squfs_metrics.h"
#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace squfs {

class EmergencyMode; // squfs_llm.h

struct RestRequest {
    std::string method;               // GET | POST | PUT | DELETE
    std::string path;                 // percent-decoded, e.g. /v1/volumes
    std::map<std::string, std::string> query;
    std::string body;                 // raw bytes (JSON text for JSON endpoints)
};

struct RestResponse {
    int status = 200;
    std::string content_type = "application/json";
    std::string body;
};

class RestServer {
public:
    // root owns every volume image the gateway serves (and the teleport
    // manifest / rep epoch sidecar files).
    explicit RestServer(std::string root);
    ~RestServer();
    RestServer(const RestServer&) = delete;
    RestServer& operator=(const RestServer&) = delete;

    // port 0 picks an ephemeral port (the test contour). Returns the bound
    // port via port(). -errno on failure.
    int start(uint16_t port, std::string& err);
    void stop();
    bool running() const { return running_.load(); }
    uint16_t port() const { return port_; }
    std::string base_url() const; // "http://127.0.0.1:<port>"

    // Attach a metrics registry: GET /metrics exposes Prometheus text output
    // and every request records op counters + a latency histogram (task d).
    void attach_metrics(MetricsRegistry* reg) { metrics_ = reg; }

    // Attach the fail-open board: /v1/probe composes the explicit degraded
    // markers (squfs-failopen/1 fragment) into its response (task f).
    void attach_failopen(EmergencyMode* em) { failopen_ = em; }

    // In-process dispatch; also the single entry point of the socket server.
    RestResponse handle(const RestRequest& req);

private:
    RestResponse route(const RestRequest& req);
    RestResponse err_json(int status, const std::string& msg, int eno = 0) const;
    std::string vol_path(const std::string& name) const;
    bool vol_known(const std::string& name) const;
    std::mutex& vol_mu(const std::string& name);

    void accept_loop();
    void serve_conn(int fd);
    std::string root_;
    int listen_fd_ = -1;
    uint16_t port_ = 0;
    std::atomic<bool> running_{false};
    std::thread accept_th_;
    std::mutex conn_mu_;
    std::set<int> conn_fds_;
    std::vector<std::thread> conn_ths_;
    std::map<std::string, std::shared_ptr<std::mutex>> vol_mus_;
    std::mutex vol_mus_mu_;
    MetricsRegistry* metrics_ = nullptr;
    EmergencyMode* failopen_ = nullptr;
};

} // namespace squfs
