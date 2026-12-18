// SPDX-License-Identifier: GPL-3.0
#include "squfs_tier.h"
#include "squfs_crypto.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <unistd.h>

namespace squfs {

namespace {

constexpr uint8_t ARCHIVE_REC_MAGIC[5] = {'Q','T','A','R','1'};
constexpr uint32_t ARCHIVE_HDR = 5 + 8 + 4 + 4;   // magic, extent, len, crc32c

void put_le32(uint8_t* p, uint32_t v) { p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); p[2] = uint8_t(v >> 16); p[3] = uint8_t(v >> 24); }
void put_le64(uint8_t* p, uint64_t v) { put_le32(p, uint32_t(v)); put_le32(p + 4, uint32_t(v >> 32)); }
uint32_t get_le32(const uint8_t* p) { return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24); }
uint64_t get_le64(const uint8_t* p) { return uint64_t(get_le32(p)) | (uint64_t(get_le32(p + 4)) << 32); }

} // namespace

IBackend* TierPool::tier_store(Tier t, IBackend* hot, IBackend* warm) {
    return t == Tier::WARM ? warm : hot;
}

TierPool::TierPool(IBackend* hot, IBackend* warm, TierPoolOptions opts, std::string* err)
    : hot_(hot), warm_(warm), opts_(std::move(opts)) {
    if (!hot_ || !warm_) { if (err) *err = "TierPool: hot/warm stores are required"; return; }
    if (opts_.extent_bytes == 0) { if (err) *err = "TierPool: extent_bytes must be non-zero"; return; }
    if (opts_.stripe_bytes % opts_.extent_bytes == 0)
        batch_ = opts_.stripe_bytes / opts_.extent_bytes;
    else if (opts_.extent_bytes % opts_.stripe_bytes == 0)
        batch_ = 1;
    else {
        if (err) *err = "TierPool: stripe_bytes must be a multiple of extent_bytes (or vice versa)";
        return;
    }
    if (opts_.archive_path.empty()) { if (err) *err = "TierPool: archive_path is required"; return; }
    archive_ = make_file_backend(opts_.archive_path, false, err);
    if (!archive_) return;
    archive_end_ = archive_->size();
}

TierPool::~TierPool() = default;

TierExtRec& TierPool::touch(uint64_t extent) {
    TierExtRec& r = recs_[extent];
    r.accesses++;
    r.last_tick = ++tick_;
    return r;
}

const TierExtRec* TierPool::stat(uint64_t extent) const {
    auto it = recs_.find(extent);
    return it == recs_.end() ? nullptr : &it->second;
}

std::vector<uint64_t> TierPool::extents() const {
    std::vector<uint64_t> out;
    for (const auto& kv : recs_) out.push_back(kv.first);
    return out;
}

uint64_t TierPool::resident_count(Tier t) const {
    uint64_t n = 0;
    for (const auto& kv : recs_)
        if (kv.second.tier == t && kv.second.loc == ExtentLoc::RESIDENT) ++n;
    return n;
}

ssize_t TierPool::read(uint64_t extent, void* buf) {
    auto it = recs_.find(extent);
    if (it == recs_.end() || it->second.loc == ExtentLoc::STUB) return -ENODATA;
    IBackend* store = tier_store(it->second.tier, hot_, warm_);
    ssize_t r = store->pread(extent * opts_.extent_bytes, buf, size_t(opts_.extent_bytes));
    if (r < 0) return r;
    touch(extent);
    return r;
}

ssize_t TierPool::write(uint64_t extent, const void* buf) {
    auto it = recs_.find(extent);
    if (it != recs_.end() && it->second.loc == ExtentLoc::STUB) return -ENODATA;  // recall first
    ssize_t w = hot_->pwrite(extent * opts_.extent_bytes, buf, size_t(opts_.extent_bytes));
    if (w < 0) return w;
    if (it != recs_.end() && it->second.tier == Tier::WARM)
        warm_->trim(extent * opts_.extent_bytes, size_t(opts_.extent_bytes));
    TierExtRec& r = touch(extent);
    r.tier = Tier::HOT;
    r.loc = ExtentLoc::RESIDENT;
    r.crc32c = crc32c(buf, size_t(opts_.extent_bytes));
    return w;
}

int TierPool::stub_out(uint64_t extent) {
    auto it = recs_.find(extent);
    if (it == recs_.end() || it->second.loc == ExtentLoc::STUB) return -ENODATA;
    TierExtRec& r = it->second;
    std::vector<uint8_t> data(size_t(opts_.extent_bytes));
    IBackend* store = tier_store(r.tier, hot_, warm_);
    ssize_t got = store->pread(extent * opts_.extent_bytes, data.data(), data.size());
    if (got != (ssize_t)data.size()) return got < 0 ? int(-got) : -EIO;
    const uint32_t crc = crc32c(data.data(), data.size());

    uint8_t hdr[ARCHIVE_HDR];
    std::memcpy(hdr, ARCHIVE_REC_MAGIC, 5);
    put_le64(hdr + 5, extent);
    put_le32(hdr + 13, uint32_t(data.size()));
    put_le32(hdr + 17, crc);
    if (archive_->pwrite(archive_end_, hdr, sizeof(hdr)) != (ssize_t)sizeof(hdr)) return -EIO;
    if (archive_->pwrite(archive_end_ + sizeof(hdr), data.data(), data.size()) != (ssize_t)data.size()) return -EIO;
    archive_->flush();
    const uint64_t rec_off = archive_end_;
    archive_end_ += sizeof(hdr) + data.size();

    store->trim(extent * opts_.extent_bytes, data.size());
    r.tier = Tier::COLD;
    r.loc = ExtentLoc::STUB;
    r.crc32c = crc;
    r.stub_off = rec_off;
    r.stub_len = uint32_t(sizeof(hdr) + data.size());
    return 0;
}

int TierPool::recall(uint64_t extent) {
    auto it = recs_.find(extent);
    if (it == recs_.end() || it->second.loc != ExtentLoc::STUB) return -ENODATA;
    TierExtRec& r = it->second;
    uint8_t hdr[ARCHIVE_HDR];
    if (archive_->pread(r.stub_off, hdr, sizeof(hdr)) != (ssize_t)sizeof(hdr)) return -EIO;
    if (std::memcmp(hdr, ARCHIVE_REC_MAGIC, 5) != 0 || get_le64(hdr + 5) != extent)
        return -EBADMSG;
    const uint32_t len = get_le32(hdr + 13);
    const uint32_t crc = get_le32(hdr + 17);
    if (len != opts_.extent_bytes) return -EBADMSG;
    std::vector<uint8_t> data(len);
    if (archive_->pread(r.stub_off + sizeof(hdr), data.data(), len) != (ssize_t)len) return -EIO;
    if (crc32c(data.data(), len) != crc) return -EBADMSG;      // integrity gate
    ssize_t w = hot_->pwrite(extent * opts_.extent_bytes, data.data(), len);
    if (w != (ssize_t)len) return w < 0 ? int(-w) : -EIO;
    touch(extent);
    r.tier = Tier::HOT;
    r.loc = ExtentLoc::RESIDENT;
    r.crc32c = crc;
    return 0;
}

int TierPool::migrate() {
    int moved = 0;
    // hot -> warm: coldest-resident first, batched to whole stripes
    for (;;) {
        std::vector<std::pair<uint64_t, uint64_t>> cand;   // (tick, extent)
        for (const auto& kv : recs_)
            if (kv.second.tier == Tier::HOT && kv.second.loc == ExtentLoc::RESIDENT)
                cand.emplace_back(kv.second.last_tick, kv.first);
        if (cand.size() <= opts_.hot_capacity_extents) break;
        std::sort(cand.begin(), cand.end());
        const size_t n = std::min(batch_, cand.size());
        std::vector<uint8_t> data(size_t(opts_.extent_bytes));
        size_t done = 0;
        for (size_t i = 0; i < cand.size() && done < n; ++i) {
            const uint64_t ext = cand[i].second;
            TierExtRec& r = recs_[ext];
            if (r.tier != Tier::HOT || r.loc != ExtentLoc::RESIDENT) continue;  // re-check
            ssize_t got = hot_->pread(ext * opts_.extent_bytes, data.data(), data.size());
            if (got != (ssize_t)data.size()) return got < 0 ? int(-got) : -EIO;
            ssize_t w = warm_->pwrite(ext * opts_.extent_bytes, data.data(), data.size());
            if (w != (ssize_t)data.size()) return w < 0 ? int(-w) : -EIO;
            hot_->trim(ext * opts_.extent_bytes, data.size());
            r.tier = Tier::WARM;            // temperature survives the move
            ++done;
            ++moved;
        }
        if (done == 0) break;
    }
    // warm -> cold (offline stub): coldest-resident first, batched
    for (;;) {
        std::vector<std::pair<uint64_t, uint64_t>> cand;
        for (const auto& kv : recs_)
            if (kv.second.tier == Tier::WARM && kv.second.loc == ExtentLoc::RESIDENT)
                cand.emplace_back(kv.second.last_tick, kv.first);
        if (cand.size() <= opts_.warm_capacity_extents) break;
        std::sort(cand.begin(), cand.end());
        const size_t n = std::min(batch_, cand.size());
        size_t done = 0;
        for (size_t i = 0; i < n; ++i) {
            int rc = stub_out(cand[i].second);
            if (rc != 0 && rc != -ENODATA) return rc;
            if (rc == 0) { ++done; ++moved; }
        }
        if (done == 0) break;
    }
    return moved;
}

int TierPool::save_meta(const std::string& path) const {
    std::ostringstream os;
    os << "{\n  \"schema\": \"squfs-tier/1\",\n  \"extent_bytes\": " << opts_.extent_bytes
       << ",\n  \"stripe_bytes\": " << opts_.stripe_bytes
       << ",\n  \"archive_end\": " << archive_end_ << ",\n  \"next_tick\": " << (tick_ + 1)
       << ",\n  \"extents\": [\n";
    bool first = true;
    for (const auto& kv : recs_) {
        const TierExtRec& r = kv.second;
        if (!first) os << ",\n";
        first = false;
        os << "    {\"id\": " << kv.first << ", \"tier\": " << uint32_t(r.tier)
           << ", \"loc\": " << uint32_t(r.loc) << ", \"crc\": " << r.crc32c
           << ", \"acc\": " << r.accesses << ", \"tick\": " << r.last_tick
           << ", \"soff\": " << r.stub_off << ", \"slen\": " << r.stub_len << "}";
    }
    os << "\n  ]\n}\n";
    std::ofstream f(path, std::ios::trunc);
    if (!f) return -EIO;
    f << os.str();
    return f.good() ? 0 : -EIO;
}

int TierPool::load_meta(const std::string& path) {
    std::ifstream f(path);
    if (!f) return -ENOENT;
    std::string j((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    // minimal fixed-order field extraction (meta is machine-written)
    auto num_after = [&](const std::string& key, uint64_t& out) -> bool {
        size_t p = j.find("\"" + key + "\"");
        if (p == std::string::npos) return false;
        p = j.find(':', p);
        if (p == std::string::npos) return false;
        ++p;
        while (p < j.size() && (j[p] == ' ' || j[p] == '\n')) ++p;
        out = std::strtoull(j.c_str() + p, nullptr, 10);
        return true;
    };
    uint64_t v;
    if (num_after("archive_end", v)) archive_end_ = v;
    if (num_after("next_tick", v)) tick_ = v;
    recs_.clear();
    size_t pos = 0;
    while ((pos = j.find("{\"id\": ", pos)) != std::string::npos) {
        uint64_t vals[8] = {0};
        bool ok = true;
        size_t q = pos + 7;
        for (int i = 0; i < 8 && ok; ++i) {
            char* end = nullptr;
            vals[i] = std::strtoull(j.c_str() + q, &end, 10);
            if (end == j.c_str() + q) { ok = false; break; }
            q = size_t(end - j.c_str());
            size_t colon = j.find(':', q);
            size_t brace = j.find('}', q);
            if (i < 7) {
                if (colon == std::string::npos || brace == std::string::npos || colon > brace) { ok = false; break; }
                q = colon + 1;
                while (q < j.size() && (j[q] == ' ' || j[q] == '\n')) ++q;
            }
        }
        if (!ok) return -EBADMSG;
        TierExtRec r {};
        r.tier = Tier(vals[1]);
        r.loc = ExtentLoc(vals[2]);
        r.crc32c = uint32_t(vals[3]);
        r.accesses = vals[4];
        r.last_tick = vals[5];
        r.stub_off = vals[6];
        r.stub_len = uint32_t(vals[7]);
        recs_[vals[0]] = r;
        pos = q;
    }
    return 0;
}

} // namespace squfs
