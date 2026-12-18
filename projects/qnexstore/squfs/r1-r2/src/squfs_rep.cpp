// SPDX-License-Identifier: GPL-3.0
#include "squfs_rep.h"
#include "squfs_crypto.h"
#include "squfs_net.h"
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

namespace squfs {

/* ================= epochs ================= */

bool epoch_less(const RepEpoch& a, const RepEpoch& b) {
    return a.term < b.term || (a.term == b.term && a.counter < b.counter);
}

bool epoch_equal(const RepEpoch& a, const RepEpoch& b) {
    return a.term == b.term && a.counter == b.counter;
}

void epoch_format(const RepEpoch& e, char out[48]) {
    std::snprintf(out, 48, "t%llu:c%llu",
                  static_cast<unsigned long long>(e.term),
                  static_cast<unsigned long long>(e.counter));
}

namespace {

constexpr uint8_t kEpochMagic[8] = {'S', 'Q', 'R', 'E', 'P', '0', '1', '\0'};
constexpr uint32_t kEpochVersion = 1;

void epoch_record_encode(uint8_t rec[72], const RepEpoch& e) {
    std::memcpy(rec, kEpochMagic, 8);
    rec[8] = static_cast<uint8_t>(kEpochVersion);
    rec[9] = rec[10] = rec[11] = 0;
    const uint64_t t = e.term, c = e.counter;
    for (int i = 0; i < 8; ++i) rec[12 + i] = static_cast<uint8_t>(t >> (8 * i));
    for (int i = 0; i < 8; ++i) rec[20 + i] = static_cast<uint8_t>(c >> (8 * i));
    for (int i = 0; i < 8; ++i) rec[28 + i] = 0; /* reserved */
    streebog256(rec, 40, rec + 40);
}

int epoch_record_decode(RepEpoch& e, const uint8_t rec[72]) {
    if (std::memcmp(rec, kEpochMagic, 8) != 0)
        return -EPROTOTYPE;
    if (rec[8] != kEpochVersion)
        return -EOPNOTSUPP;
    uint8_t sum[32];
    streebog256(rec, 40, sum);
    if (std::memcmp(sum, rec + 40, 32) != 0)
        return -EBADMSG;
    e.term = 0;
    e.counter = 0;
    for (int i = 0; i < 8; ++i) e.term |= static_cast<uint64_t>(rec[12 + i]) << (8 * i);
    for (int i = 0; i < 8; ++i) e.counter |= static_cast<uint64_t>(rec[20 + i]) << (8 * i);
    return 0;
}

} // namespace

int EpochStore::open(const std::string& path, bool create, std::string& err) {
    std::lock_guard<std::mutex> lk(mu_);
    int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0 && errno == ENOENT && create)
        fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        err = "EpochStore: cannot open " + path + ": " + std::strerror(errno);
        return -errno;
    }
    uint8_t rec[72];
    const ssize_t n = ::pread(fd, rec, sizeof(rec), 0);
    if (n == 0 && create) {
        cur_ = RepEpoch{};
        path_ = path;
        const int rc = persist(err);
        ::close(fd);
        return rc;
    }
    ::close(fd);
    if (n != static_cast<ssize_t>(sizeof(rec))) {
        err = "EpochStore: short record in " + path;
        return -EBADMSG;
    }
    const int rc = epoch_record_decode(cur_, rec);
    if (rc != 0) {
        err = "EpochStore: corrupt record in " + path;
        return rc;
    }
    path_ = path;
    return 0;
}

int EpochStore::persist(std::string& err) {
    uint8_t rec[72];
    epoch_record_encode(rec, cur_);
    int fd = ::open(path_.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd < 0) { err = std::string("EpochStore: persist open: ") + std::strerror(errno); return -errno; }
    ssize_t off = 0;
    while (off < static_cast<ssize_t>(sizeof(rec))) {
        const ssize_t k = ::pwrite(fd, rec + off, sizeof(rec) - off, off);
        if (k <= 0) { err = std::string("EpochStore: persist write: ") + std::strerror(errno); ::close(fd); return -EIO; }
        off += k;
    }
    const int rc = ::fdatasync(fd);
    ::close(fd);
    if (rc != 0) { err = std::string("EpochStore: persist fdatasync: ") + std::strerror(errno); return -EIO; }
    return 0;
}

RepEpoch EpochStore::current() const {
    std::lock_guard<std::mutex> lk(mu_);
    return cur_;
}

int EpochStore::next(RepEpoch& out) {
    std::lock_guard<std::mutex> lk(mu_);
    std::string err;
    cur_.counter++;
    const int rc = persist(err);
    if (rc != 0) { cur_.counter--; return rc; }
    out = cur_;
    return 0;
}

int EpochStore::bump_term(RepEpoch& out) {
    std::lock_guard<std::mutex> lk(mu_);
    std::string err;
    cur_.term++;
    cur_.counter = 0;
    const int rc = persist(err);
    if (rc != 0) { cur_.term--; return rc; }
    out = cur_;
    return 0;
}

int EpochStore::adopt(const RepEpoch& e) {
    std::lock_guard<std::mutex> lk(mu_);
    if (epoch_less(e, cur_))
        return -ESTALE;
    if (epoch_equal(e, cur_))
        return 0;
    std::string err;
    const RepEpoch saved = cur_;
    cur_ = e;
    const int rc = persist(err);
    if (rc != 0) { cur_ = saved; return rc; }
    return 0;
}

/* ================= membership ================= */

int RepGroup::configure(uint32_t n_param) {
    if (n_param < 1)
        return -EINVAL;
    nodes_.clear();
    n_param_ = n_param;
    m_epoch_ = 0;
    return 0;
}

int RepGroup::join(const RepNode& node, uint64_t* membership_epoch_out) {
    if (n_param_ == 0)
        return -EINVAL;
    if (node.id == 0)
        return -EINVAL;
    if (nodes_.size() >= static_cast<size_t>(2 * n_param_ + 1))
        return -ENOSPC;
    for (const RepNode& n : nodes_) {
        if (n.id == node.id)
            return -EEXIST;
        if (n.addr == node.addr)
            return -EADDRINUSE;
    }
    nodes_.push_back(node);
    m_epoch_++;
    if (membership_epoch_out != nullptr)
        *membership_epoch_out = m_epoch_;
    return 0;
}

int RepGroup::leave(uint32_t node_id, uint64_t* membership_epoch_out) {
    for (size_t i = 0; i < nodes_.size(); ++i) {
        if (nodes_[i].id == node_id) {
            nodes_.erase(nodes_.begin() + static_cast<long>(i));
            m_epoch_++;
            if (membership_epoch_out != nullptr)
                *membership_epoch_out = m_epoch_;
            return 0;
        }
    }
    return -ENOENT;
}

bool RepGroup::contains(uint32_t node_id) const {
    return get(node_id) != nullptr;
}

const RepNode* RepGroup::get(uint32_t node_id) const {
    for (const RepNode& n : nodes_) {
        if (n.id == node_id)
            return &n;
    }
    return nullptr;
}

std::vector<RepNode> RepGroup::members() const {
    return nodes_;
}

std::vector<RepNode> RepGroup::members_of(RepPlane plane) const {
    std::vector<RepNode> out;
    for (const RepNode& n : nodes_) {
        if (n.plane == plane)
            out.push_back(n);
    }
    return out;
}

size_t RepGroup::size() const {
    return nodes_.size();
}

size_t RepGroup::quorum() const {
    return static_cast<size_t>(n_param_) + 1;
}

bool RepGroup::has_quorum(const std::set<uint32_t>& live) const {
    size_t n = 0;
    for (const RepNode& node : nodes_) {
        if (live.count(node.id) != 0)
            n++;
    }
    return n >= quorum();
}

int RepGroup::validate(std::string& err) const {
    if (n_param_ == 0) {
        err = "group not configured";
        return -EINVAL;
    }
    if (nodes_.size() != static_cast<size_t>(2 * n_param_ + 1)) {
        err = "group size " + std::to_string(nodes_.size()) +
              " != 2n+1 (" + std::to_string(2 * n_param_ + 1) + ")";
        return -EINVAL;
    }
    for (size_t i = 0; i < nodes_.size(); ++i) {
        for (size_t j = i + 1; j < nodes_.size(); ++j) {
            if (nodes_[i].id == nodes_[j].id || nodes_[i].addr == nodes_[j].addr) {
                err = "duplicate member";
                return -EINVAL;
            }
        }
    }
    return 0;
}

/* ================= fencing ================= */

int FenceDomain::acquire(uint64_t range_id, uint32_t node_id, const RepEpoch& epoch,
                         uint64_t ttl_ms, uint64_t now_ms, FenceToken& out) {
    if (range_id == 0 || node_id == 0)
        return -EINVAL;
    std::lock_guard<std::mutex> lk(mu_);
    const RepEpoch wm = watermark_[range_id];
    if (epoch_less(epoch, wm))
        return -ESTALE; /* superseded epoch: foreign epochs are rejected */
    auto it = leases_.find(range_id);
    if (it != leases_.end()) {
        const Lease& L = it->second;
        const bool same_holder = L.node == node_id && epoch_equal(L.epoch, epoch);
        /* self-progression: the same node advancing its epoch supersedes its
         * own lease; a different node must wait for expiry (fencing) */
        const bool self_newer = L.node == node_id && epoch_less(L.epoch, epoch);
        if (L.active && now_ms < L.expiry_ms && !same_holder && !self_newer)
            return -EBUSY; /* live foreign lease: fencing stands */
    }
    Lease L;
    L.active = true;
    L.node = node_id;
    L.epoch = epoch;
    L.expiry_ms = now_ms + ttl_ms;
    L.seq = ++seq_;
    leases_[range_id] = L;
    if (epoch_less(watermark_[range_id], epoch))
        watermark_[range_id] = epoch;
    out.range_id = range_id;
    out.node_id = node_id;
    out.epoch = epoch;
    out.issued_ms = now_ms;
    out.expiry_ms = L.expiry_ms;
    out.seq = L.seq;
    return 0;
}

int FenceDomain::check(const FenceToken& tok, uint64_t now_ms) const {
    if (tok.range_id == 0 || tok.node_id == 0)
        return -EINVAL;
    std::lock_guard<std::mutex> lk(mu_);
    auto it = leases_.find(tok.range_id);
    if (it == leases_.end() || !it->second.active)
        return -EPERM; /* no lease: nobody may write */
    const Lease& L = it->second;
    if (L.seq != tok.seq || L.node != tok.node_id || !epoch_equal(L.epoch, tok.epoch))
        return -EPERM; /* foreign or stale token */
    if (now_ms >= L.expiry_ms)
        return -EPERM; /* lease expired: the epoch loses the range */
    return 0;
}

bool FenceDomain::fenced_epoch(uint64_t range_id, RepEpoch& out) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = watermark_.find(range_id);
    if (it == watermark_.end())
        return false;
    out = it->second;
    return true;
}

int FenceDomain::release(uint64_t range_id, uint32_t node_id, const RepEpoch& epoch) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = leases_.find(range_id);
    if (it == leases_.end() || !it->second.active)
        return -ENOENT;
    if (it->second.node != node_id || !epoch_equal(it->second.epoch, epoch))
        return -EPERM;
    it->second.active = false;
    return 0;
}

/* ================= heartbeats ================= */

std::pair<uint32_t, uint32_t> LinkHub::key(uint32_t a, uint32_t b) {
    return a < b ? std::make_pair(a, b) : std::make_pair(b, a);
}

void LinkHub::attach(uint32_t node_id, std::function<void(const Heartbeat&)> deliver) {
    std::lock_guard<std::mutex> lk(mu_);
    nodes_[node_id] = std::move(deliver);
}

void LinkHub::detach(uint32_t node_id) {
    std::lock_guard<std::mutex> lk(mu_);
    nodes_.erase(node_id);
}

int LinkHub::send_to(uint32_t peer_id, const Heartbeat& hb) {
    std::function<void(const Heartbeat&)> cb;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (severed_.count(key(hb.node_id, peer_id)) != 0)
            return -EPIPE; /* partitioned link: drop */
        auto it = nodes_.find(peer_id);
        if (it == nodes_.end())
            return -EPIPE;
        cb = it->second;
    }
    cb(hb);
    return 0;
}

void LinkHub::sever(uint32_t a, uint32_t b) {
    std::lock_guard<std::mutex> lk(mu_);
    severed_.insert(key(a, b));
}

void LinkHub::heal(uint32_t a, uint32_t b) {
    std::lock_guard<std::mutex> lk(mu_);
    severed_.erase(key(a, b));
}

HeartbeatEngine::HeartbeatEngine(uint32_t node_id, const RepEpoch& epoch, BeatTransport* transport,
                                 std::vector<uint32_t> peers, uint64_t interval_ms, uint32_t miss_limit)
    : node_id_(node_id), transport_(transport), peers_(std::move(peers)),
      interval_ms_(interval_ms), miss_limit_(miss_limit), epoch_(epoch) {
}

HeartbeatEngine::~HeartbeatEngine() {
    stop();
}

void HeartbeatEngine::start() {
    std::lock_guard<std::mutex> lk(mu_);
    if (started_)
        return;
    stop_ = false;
    started_ = true;
    th_ = std::thread([this] { loop(); });
}

void HeartbeatEngine::stop() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!started_)
            return;
        stop_ = true;
        cv_.notify_all();
    }
    if (th_.joinable())
        th_.join();
    mu_.lock();
    started_ = false;
    mu_.unlock();
}

void HeartbeatEngine::inject(const Heartbeat& hb) {
    std::lock_guard<std::mutex> lk(mu_);
    last_recv_ms_[hb.node_id] = now_ms();
    recv_count_[hb.node_id]++;
    peer_epochs_[hb.node_id] = hb.epoch;
}

void HeartbeatEngine::publish_epoch(const RepEpoch& e) {
    std::lock_guard<std::mutex> lk(mu_);
    epoch_ = e;
}

RepEpoch HeartbeatEngine::published_epoch() const {
    std::lock_guard<std::mutex> lk(mu_);
    return epoch_;
}

bool HeartbeatEngine::peer_alive(uint32_t peer) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = last_recv_ms_.find(peer);
    if (it == last_recv_ms_.end())
        return false;
    const uint64_t age = now_ms() - it->second;
    return age <= interval_ms_ * miss_limit_;
}

std::set<uint32_t> HeartbeatEngine::alive_peers() const {
    std::set<uint32_t> out;
    std::lock_guard<std::mutex> lk(mu_);
    const uint64_t now = now_ms();
    for (const auto& kv : last_recv_ms_) {
        if (now - kv.second <= interval_ms_ * miss_limit_)
            out.insert(kv.first);
    }
    return out;
}

size_t HeartbeatEngine::alive_count() const {
    return alive_peers().size() + 1; /* + self */
}

uint64_t HeartbeatEngine::emitted() const {
    std::lock_guard<std::mutex> lk(mu_);
    return emitted_;
}

uint64_t HeartbeatEngine::received(uint32_t peer) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = recv_count_.find(peer);
    return it == recv_count_.end() ? 0 : it->second;
}

bool HeartbeatEngine::peer_epoch(uint32_t peer, RepEpoch& out) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = peer_epochs_.find(peer);
    if (it == peer_epochs_.end())
        return false;
    out = it->second;
    return true;
}

void HeartbeatEngine::loop() {
    std::unique_lock<std::mutex> lk(mu_);
    while (!stop_) {
        Heartbeat hb;
        hb.node_id = node_id_;
        hb.epoch = epoch_;
        hb.seq = ++seq_;
        hb.sent_ms = now_ms();
        const std::vector<uint32_t> peers = peers_;
        ++emitted_;
        lk.unlock();
        for (uint32_t p : peers) {
            if (transport_ != nullptr)
                transport_->send_to(p, hb);
        }
        lk.lock();
        cv_.wait_for(lk, std::chrono::milliseconds(interval_ms_), [this] { return stop_; });
    }
}

} // namespace squfs
