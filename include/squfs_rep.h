// SPDX-License-Identifier: GPL-3.0
// SQUFS replication group core (ADR-120, ЭТАП 4):
//   - 2N+1 membership (join/leave, quorum arithmetic, membership epoch);
//   - persistent monotonic epochs {term, counter} (file-backed, fsync'd,
//     regression refused, foreign higher epochs adoptable for merge);
//   - fencing: lease tokens over extent ranges — whoever writes holds the
//     epoch lease of its range; an expired or foreign-epoch token is rejected;
//   - heartbeats with split detection: a small engine emits beats through a
//     pluggable transport seam (in-memory LinkHub for tests/single-process),
//     peers age out after interval*miss_limit, quorum view per node.
// All clock inputs are explicit (now_ms) so fencing tests run on a
// deterministic fake clock; HeartbeatEngine uses the real clock.
#pragma once
#include <cstdint>
#include <condition_variable>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace squfs {

/* ---- persistent monotonic epoch {term, counter} ---- */

struct RepEpoch {
    uint64_t term = 0;
    uint64_t counter = 0;
};

bool epoch_less(const RepEpoch& a, const RepEpoch& b);   /* lexicographic {term, counter} */
bool epoch_equal(const RepEpoch& a, const RepEpoch& b);
void epoch_format(const RepEpoch& e, char out[48]);      /* "t<term>:c<counter>" */

/* File-backed epoch record (72 bytes, magic + version + epoch + Streebog-256).
 * Every mutation is persisted with fdatasync before returning. A corrupted
 * record is refused (-EBADMSG) rather than silently re-initialised. */
class EpochStore {
public:
    int open(const std::string& path, bool create, std::string& err);
    RepEpoch current() const;
    int next(RepEpoch& out);        /* counter++ (same term) */
    int bump_term(RepEpoch& out);   /* term++, counter = 0 */
    int adopt(const RepEpoch& e);   /* merge a foreign higher epoch; -ESTALE on regression */
    const std::string& path() const { return path_; }

private:
    int persist(std::string& err);
    RepEpoch cur_;
    std::string path_;
    mutable std::mutex mu_;
};

/* ---- 2N+1 membership ---- */

enum class RepPlane : uint8_t {
    A = 0,
    B = 1,
    Observer = 2,
};

struct RepNode {
    uint32_t id = 0;
    RepPlane plane = RepPlane::A;
    std::string addr;   /* "ip:port" of the replication port (unique in the group) */
};

class RepGroup {
public:
    /* n_param >= 1; the group admits exactly 2*n_param + 1 members and
     * keeps quorum at n_param + 1. */
    int configure(uint32_t n_param);
    int join(const RepNode& node, uint64_t* membership_epoch_out = nullptr);
    int leave(uint32_t node_id, uint64_t* membership_epoch_out = nullptr);
    bool contains(uint32_t node_id) const;
    const RepNode* get(uint32_t node_id) const;
    std::vector<RepNode> members() const;
    std::vector<RepNode> members_of(RepPlane plane) const;
    size_t size() const;
    size_t quorum() const;
    bool has_quorum(const std::set<uint32_t>& live) const;
    /* Full group (size == 2*n+1) with unique ids/addresses. */
    int validate(std::string& err) const;
    uint64_t membership_epoch() const { return m_epoch_; }

private:
    uint32_t n_param_ = 0;
    uint64_t m_epoch_ = 0;
    std::vector<RepNode> nodes_;
};

/* ---- fencing: lease tokens over extent ranges ---- */

struct FenceToken {
    uint64_t range_id = 0;   /* extent or extent-range id */
    uint32_t node_id = 0;
    RepEpoch epoch{};
    uint64_t issued_ms = 0;
    uint64_t expiry_ms = 0;
    uint64_t seq = 0;        /* lease sequence, monotonic per domain */
};

class FenceDomain {
public:
    /* Become the writer of `range_id`. Grants when there is no live lease, the
     * live lease belongs to the same (node, epoch) (extension), or the current
     * lease is expired. Refuses:
     *   -ESTALE  epoch < fenced epoch watermark (superseded by a newer epoch)
     *   -EBUSY   a different live node/epoch holds the lease (fencing: the
     *            foreign epoch is rejected while the lease stands)
     * Time is the caller's clock (now_ms), enabling deterministic tests. */
    int acquire(uint64_t range_id, uint32_t node_id, const RepEpoch& epoch,
                uint64_t ttl_ms, uint64_t now_ms, FenceToken& out);

    /* Validate a write under `tok` at `now_ms`:
     *   0        accepted (live lease, exact token match)
     *   -EPERM   no lease / foreign or stale lease / expired lease
     *   -EINVAL  malformed token (zero range or node) */
    int check(const FenceToken& tok, uint64_t now_ms) const;

    /* Highest epoch ever fenced on the range (merge watermark). */
    bool fenced_epoch(uint64_t range_id, RepEpoch& out) const;

    /* Voluntary give-up by the current lease holder only. */
    int release(uint64_t range_id, uint32_t node_id, const RepEpoch& epoch);

private:
    struct Lease {
        bool active = false;
        uint32_t node = 0;
        RepEpoch epoch{};
        uint64_t expiry_ms = 0;
        uint64_t seq = 0;
    };
    std::map<uint64_t, Lease> leases_;        /* range -> current lease */
    std::map<uint64_t, RepEpoch> watermark_;  /* range -> fenced epoch max */
    uint64_t seq_ = 0;
    mutable std::mutex mu_;
};

/* ---- heartbeats with split detection ---- */

struct Heartbeat {
    uint32_t node_id = 0;
    RepEpoch epoch{};
    uint64_t seq = 0;
    uint64_t sent_ms = 0;
};

/* Delivery seam. Production: a datagram/TCP backend over squfs_net; tests and
 * single-process deployments: LinkHub below. */
class BeatTransport {
public:
    virtual ~BeatTransport() = default;
    virtual int send_to(uint32_t peer_id, const Heartbeat& hb) = 0;
};

/* Thread-safe in-process mesh. send_to() delivers inline in the sender's
 * thread. sever(a,b) drops traffic both ways until heal(a,b); detached nodes
 * make delivery fail with -EPIPE. */
class LinkHub : public BeatTransport {
public:
    void attach(uint32_t node_id, std::function<void(const Heartbeat&)> deliver);
    void detach(uint32_t node_id);
    int send_to(uint32_t peer_id, const Heartbeat& hb) override;
    void sever(uint32_t a, uint32_t b);
    void heal(uint32_t a, uint32_t b);

private:
    static std::pair<uint32_t, uint32_t> key(uint32_t a, uint32_t b);
    std::mutex mu_;
    std::map<uint32_t, std::function<void(const Heartbeat&)>> nodes_;
    std::set<std::pair<uint32_t, uint32_t>> severed_;
};

/* Emits heartbeats to `peers` every interval_ms through `transport` and ages
 * out peers silent for longer than interval_ms * miss_limit. Epochs are
 * publishable at runtime (thread-safe). alive_count() includes self. */
class HeartbeatEngine {
public:
    HeartbeatEngine(uint32_t node_id, const RepEpoch& epoch, BeatTransport* transport,
                    std::vector<uint32_t> peers, uint64_t interval_ms, uint32_t miss_limit);
    ~HeartbeatEngine();
    HeartbeatEngine(const HeartbeatEngine&) = delete;
    HeartbeatEngine& operator=(const HeartbeatEngine&) = delete;

    void start();
    void stop();

    /* Delivery entry used by the transport (LinkHub calls it inline). */
    void inject(const Heartbeat& hb);

    void publish_epoch(const RepEpoch& e);
    RepEpoch published_epoch() const;
    uint32_t node_id() const { return node_id_; }

    bool peer_alive(uint32_t peer) const;
    std::set<uint32_t> alive_peers() const; /* excludes self */
    size_t alive_count() const;             /* includes self */
    uint64_t emitted() const;
    uint64_t received(uint32_t peer) const;
    /* Epoch carried by the peer's most recent heartbeat (unset -> false). */
    bool peer_epoch(uint32_t peer, RepEpoch& out) const;

private:
    void loop();
    uint32_t node_id_;
    BeatTransport* transport_;
    std::vector<uint32_t> peers_;
    uint64_t interval_ms_;
    uint32_t miss_limit_;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    bool stop_ = false;
    bool started_ = false;
    RepEpoch epoch_;
    uint64_t seq_ = 0;
    uint64_t emitted_ = 0;
    std::map<uint32_t, uint64_t> last_recv_ms_;
    std::map<uint32_t, uint64_t> recv_count_;
    std::map<uint32_t, RepEpoch> peer_epochs_;
    std::thread th_;
};

} // namespace squfs
