// SPDX-License-Identifier: GPL-3.0
// test_smbd — end-to-end exercise of the SQUFS SMB2.1 Front-End (MS-SMB2
// dialect 0x0210) over 127.0.0.1 with an in-test hand-rolled SMB2 client
// (no external smbclient). Scenario per cycle: NEGOTIATE -> SESSION_SETUP
// (raw NTLMSSP anonymous/guest) -> TREE_CONNECT -> CREATE -> WRITE -> READ
// (byte-exact vs the deterministic inheritance-matrix pattern) -> QUERY_INFO
// -> QUERY_DIRECTORY (paging/resume/single-entry) -> CLOSE -> delete via
// CREATE(FILE_DELETE_ON_CLOSE)+CLOSE -> TREE_DISCONNECT -> LOGOFF, plus
// multi-component paths, MKDIR-via-CREATE, 60-entry paging, negative cases,
// a read-only export phase, the squfs stub backend phase and a 4-thread
// concurrent phase (data-race workload for the TSan contour, ADR-117).
#include "squfs_smbd.h"
#include "test_util.h"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace squfs;

namespace {

// ---- SMB2 status codes used by the test ----
enum : uint32_t {
    ST_SUCCESS = 0x00000000,
    ST_BUFFER_OVERFLOW = 0x80000005,
    ST_NO_MORE_FILES = 0x80000006,
    ST_NOT_IMPLEMENTED = 0xC0000002,
    ST_INVALID_HANDLE = 0xC0000008,
    ST_INVALID_PARAMETER = 0xC000000D,
    ST_INVALID_DEVICE_REQUEST = 0xC0000010,
    ST_END_OF_FILE = 0xC0000011,
    ST_MORE_PROCESSING_REQUIRED = 0xC0000016,
    ST_OBJECT_NAME_INVALID = 0xC0000033,
    ST_OBJECT_NAME_NOT_FOUND = 0xC0000034,
    ST_OBJECT_NAME_COLLISION = 0xC0000035,
    ST_FILE_IS_A_DIRECTORY = 0xC00000BA,
    ST_BAD_NETWORK_NAME = 0xC00000CC,
    ST_MEDIA_WRITE_PROTECTED = 0xC00000A2,
    ST_NOT_A_DIRECTORY = 0xC0000103,
    ST_FILE_CLOSED = 0xC0000128,
};

inline uint16_t get_be16(const uint8_t* p) { return uint16_t((uint32_t(p[0]) << 8) | uint32_t(p[1])); }
inline uint32_t get_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
inline uint64_t get_be64(const uint8_t* p) { return (uint64_t(get_be32(p)) << 32) | uint64_t(get_be32(p + 4)); }
inline void put_be16(uint8_t* p, uint16_t v) { p[0] = uint8_t(v >> 8); p[1] = uint8_t(v); }
inline void put_be32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v >> 24); p[1] = uint8_t(v >> 16); p[2] = uint8_t(v >> 8); p[3] = uint8_t(v);
}
inline void put_be64(uint8_t* p, uint64_t v) { put_be32(p, uint32_t(v >> 32)); put_be32(p + 4, uint32_t(v)); }

struct Writer {
    std::vector<uint8_t> b;
    void be16(uint16_t v) { size_t o = b.size(); b.resize(o + 2); put_be16(b.data() + o, v); }
    void be32(uint32_t v) { size_t o = b.size(); b.resize(o + 4); put_be32(b.data() + o, v); }
    void be64(uint64_t v) { size_t o = b.size(); b.resize(o + 8); put_be64(b.data() + o, v); }
    void u8(uint8_t v) { b.push_back(v); }
    void bytes(const uint8_t* p, size_t n) { b.insert(b.end(), p, p + n); }
    void zeros(size_t n) { b.resize(b.size() + n, 0); }
};
std::string u16le(const std::string& s) {
    std::string out;
    for (char c : s) { out.push_back(c); out.push_back(0); }
    return out;
}

int read_full(int fd, void* buf, size_t n) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) return -1;
        got += size_t(r);
    }
    return 0;
}
int write_full(int fd, const void* buf, size_t n) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, p + sent, n - sent);
        if (w <= 0) return -1;
        sent += size_t(w);
    }
    return 0;
}
int tcp_connect_port(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0);
    struct sockaddr_in sa {};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(fd, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) == 0);
    return fd;
}

// ---- minimal SMB2 client (self-contained, mirrors the server codec) ----
struct Smb2Client {
    static constexpr size_t HDR = 64;
    int fd;
    uint64_t msgid = 0;
    uint64_t session = 0;
    uint32_t tree = 0;
    uint16_t dialect = 0;

    explicit Smb2Client(int f) : fd(f) {}

    // send one request, read one response; returns status; payload = bytes after hdr
    uint32_t xchg(uint16_t cmd, const std::vector<uint8_t>& body, std::vector<uint8_t>* payload,
                  bool new_session = false) {
        Writer w;
        const uint8_t proto[4] = {0xFE, 'S', 'M', 'B'};
        w.bytes(proto, 4);
        w.be16(HDR);                       // structure size
        w.be16(0);                         // credit charge
        w.be32(0);                         // status (requests: 0)
        w.be16(cmd);
        w.be16(1);                         // credit request
        w.be32(0);                         // flags
        w.be32(0);                         // next command
        w.be64(++msgid);
        w.be32(0);                         // reserved
        w.be32(tree);
        w.be64(new_session ? 0 : session);
        w.zeros(16);                       // signature
        w.bytes(body.data(), body.size());
        uint8_t nb[4] = {0x00, uint8_t(w.b.size() >> 16), uint8_t(w.b.size() >> 8), uint8_t(w.b.size())};
        CHECK(write_full(fd, nb, 4) == 0 && write_full(fd, w.b.data(), w.b.size()) == 0);
        uint8_t rnb[4];
        CHECK(read_full(fd, rnb, 4) == 0);
        CHECK(rnb[0] == 0x00);
        uint32_t mlen = (uint32_t(rnb[1]) << 16) | (uint32_t(rnb[2]) << 8) | uint32_t(rnb[3]);
        CHECK(mlen >= HDR && mlen <= 8 * 1024 * 1024);
        std::vector<uint8_t> msg(mlen);
        CHECK(read_full(fd, msg.data(), mlen) == 0);
        CHECK(std::memcmp(msg.data(), "\xfeSMB", 4) == 0);
        CHECK(get_be16(msg.data() + 12) == cmd);
        CHECK(get_be64(msg.data() + 24) == msgid);
        uint32_t status = get_be32(msg.data() + 8);
        session = get_be64(msg.data() + 40);
        tree = get_be32(msg.data() + 36);
        payload->assign(msg.begin() + HDR, msg.end());
        return status;
    }

    uint32_t negotiate() {
        Writer b;
        b.be16(36); b.be16(1); b.be16(1); b.be16(0); b.be32(0);
        for (int i = 0; i < 16; ++i) b.u8(uint8_t(i * 7 + 1));   // client guid
        b.be64(0);                            // ClientStartTime
        b.be16(0x0210);                       // SMB 2.1 dialect
        std::vector<uint8_t> p;
        uint32_t st = xchg(0x0000, b.b, &p, true);
        CHECK(st == ST_SUCCESS);
        dialect = get_be16(p.data() + 4);
        CHECK(dialect == 0x0210);
        uint32_t maxread = get_be32(p.data() + 32);
        CHECK(maxread != 0);
        return st;
    }

    uint32_t session_setup_anon() {
        // step 1: NTLMSSP NEGOTIATE (anonymous flags)
        Writer ntlm;
        ntlm.bytes(reinterpret_cast<const uint8_t*>("NTLMSSP\0"), 8);
        ntlm.be32(1);
        ntlm.be32(0x00000800 | 0x00000001 | 0x00000004);   // ANONYMOUS|UNICODE|REQUEST_TARGET
        Writer b1;
        b1.be16(25); b1.u8(0); b1.u8(1); b1.be32(0); b1.be32(0);
        b1.be16(HDR + 24); b1.be16(uint16_t(ntlm.b.size())); b1.be64(0);
        b1.bytes(ntlm.b.data(), ntlm.b.size());
        std::vector<uint8_t> p;
        uint32_t st = xchg(0x0001, b1.b, &p, true);
        CHECK(st == ST_MORE_PROCESSING_REQUIRED);
        uint16_t blob_len = get_be16(p.data() + 6);
        CHECK(blob_len >= 12);
        CHECK(std::memcmp(p.data() + 8, "NTLMSSP\0", 8) == 0);
        CHECK(get_be32(p.data() + 16) == 2);              // CHALLENGE
        // step 2: NTLMSSP AUTHENTICATE (empty identity -> guest)
        Writer auth;
        auth.bytes(reinterpret_cast<const uint8_t*>("NTLMSSP\0"), 8);
        auth.be32(3);
        for (int i = 0; i < 6; ++i) { auth.be16(0); auth.be16(0); auth.be32(0); } // 6 empty triplets
        auth.be32(0x00000800);                            // ANONYMOUS
        Writer b2;
        b2.be16(25); b2.u8(0); b2.u8(1); b2.be32(0); b2.be32(0);
        b2.be16(HDR + 24); b2.be16(uint16_t(auth.b.size())); b2.be64(session);
        b2.bytes(auth.b.data(), auth.b.size());
        st = xchg(0x0001, b2.b, &p);
        CHECK(st == ST_SUCCESS);
        CHECK((get_be16(p.data() + 2) & 0x0001) != 0);    // IS_GUEST
        return st;
    }

    uint32_t tree_connect(const std::string& share) {
        std::string path = u16le("\\\\127.0.0.1\\" + share);
        Writer b;
        b.be16(9); b.be16(0); b.be16(HDR + 8); b.be16(uint16_t(path.size()));
        b.bytes(reinterpret_cast<const uint8_t*>(path.data()), path.size());
        std::vector<uint8_t> p;
        return xchg(0x0003, b.b, &p);
    }

    struct CreateRes { uint32_t action; uint64_t eof; uint32_t attrs; uint8_t fid[16]; };
    uint32_t create(const std::string& name, uint32_t access, uint32_t dispo, uint32_t options,
                    CreateRes* cr) {
        std::string nm = u16le(name);
        Writer b;
        b.be16(57); b.u8(0); b.u8(0); b.be32(2); b.be64(0); b.be64(0);
        b.be32(access); b.be32(0); b.be32(0x00000003);   // share R|W
        b.be32(dispo); b.be32(options);
        b.be16(HDR + 56); b.be16(uint16_t(nm.size()));
        b.be32(0); b.be32(0);
        b.bytes(reinterpret_cast<const uint8_t*>(nm.data()), nm.size());
        std::vector<uint8_t> p;
        uint32_t st = xchg(0x0005, b.b, &p);
        if (st == ST_SUCCESS) {
            cr->action = get_be32(p.data() + 4);
            cr->eof = get_be64(p.data() + 48);
            cr->attrs = get_be32(p.data() + 56);
            std::memcpy(cr->fid, p.data() + 64, 16);
        }
        return st;
    }

    uint32_t read(const uint8_t fid[16], uint64_t off, size_t len, std::vector<uint8_t>* data) {
        Writer b;
        b.be16(49); b.u8(0); b.u8(0); b.be32(uint32_t(len)); b.be64(off);
        b.bytes(fid, 16); b.be32(0); b.be32(0); b.be32(0); b.be16(0); b.be16(0);
        std::vector<uint8_t> p;
        uint32_t st = xchg(0x0008, b.b, &p);
        if (st == ST_SUCCESS) {
            uint32_t dl = get_be32(p.data() + 4);
            CHECK(p.size() >= 16 + dl);
            data->assign(p.begin() + 16, p.begin() + 16 + dl);
        }
        return st;
    }

    uint32_t write(const uint8_t fid[16], uint64_t off, const std::vector<uint8_t>& data, uint32_t* written) {
        Writer b;
        b.be16(49); b.be16(HDR + 48); b.be32(uint32_t(data.size())); b.be64(off);
        b.bytes(fid, 16); b.be32(0); b.be32(0); b.be16(0); b.be16(0); b.be32(0);
        b.bytes(data.data(), data.size());
        std::vector<uint8_t> p;
        uint32_t st = xchg(0x0009, b.b, &p);
        if (st == ST_SUCCESS) *written = get_be32(p.data() + 4);
        return st;
    }

    uint32_t close(const uint8_t fid[16], uint16_t flags = 0) {
        Writer b;
        b.be16(24); b.be16(flags); b.be32(0);   // Reserved(4): FileId at offset 8
        b.bytes(fid, 16);
        std::vector<uint8_t> p;
        return xchg(0x0006, b.b, &p);
    }

    struct DirEnt { uint32_t index; std::string name; uint64_t file_id; uint32_t attrs; uint64_t eof; };
    // one QUERY_DIRECTORY call; returns status; entries appended (chains walked)
    uint32_t query_dir(const uint8_t fid[16], uint8_t info_class, uint8_t flags, uint32_t file_index,
                       const std::string& pattern, uint32_t out_len, std::vector<DirEnt>* ents) {
        std::string pat = u16le(pattern);
        Writer b;
        b.be16(33); b.u8(info_class); b.u8(flags); b.be32(file_index);
        b.bytes(fid, 16);
        b.be16(HDR + 32); b.be16(uint16_t(pat.size())); b.be32(out_len);
        b.bytes(reinterpret_cast<const uint8_t*>(pat.data()), pat.size());
        std::vector<uint8_t> p;
        uint32_t st = xchg(0x000E, b.b, &p);
        if (st != ST_SUCCESS) return st;
        uint32_t olen = get_be32(p.data() + 4);
        CHECK(p.size() >= 8 + olen);
        const uint8_t* q = p.data() + 8;
        size_t off = 0;
        size_t fixed = info_class == 0x0C ? 12 : (info_class == 0x01 ? 64 : (info_class == 0x02 ? 68 :
                       (info_class == 0x03 ? 94 : 104)));
        while (off < olen) {
            uint32_t next = get_be32(q + off);
            DirEnt e {};
            e.index = get_be32(q + off + 4);
            if (fixed >= 64) {
                e.eof = get_be64(q + off + 48);
                e.attrs = get_be32(q + off + 56);
            }
            if (fixed == 104) e.file_id = get_be64(q + off + 96);
            uint32_t nl = get_be32(q + off + (fixed >= 64 ? 60 : 8));
            CHECK(off + fixed + nl <= olen);
            for (uint32_t k = 0; k + 1 < nl; k += 2) e.name.push_back(char(q[off + fixed + k]));
            ents->push_back(std::move(e));
            if (!next) break;
            CHECK(next >= fixed && off + next <= olen);
            off += next;
        }
        return ST_SUCCESS;
    }

    uint32_t query_info_basic_standard(const uint8_t fid[16], uint64_t* eof, uint64_t* file_id, uint32_t* attrs) {
        Writer b;
        b.be16(41); b.u8(0x01); b.u8(0x12); b.be32(1024); b.be16(0); b.u8(0); b.be16(0);
        b.be32(0); b.be32(0);
        b.bytes(fid, 16);
        std::vector<uint8_t> p;
        uint32_t st = xchg(0x0010, b.b, &p);   // FILE_ALL_INFORMATION
        if (st == ST_SUCCESS) {
            CHECK(get_be32(p.data() + 4) >= 108);
            const uint8_t* q = p.data() + 8;
            *attrs = get_be32(q + 36);         // basic attributes
            *eof = get_be64(q + 48);           // standard end of file
            *file_id = get_be64(q + 72);       // internal index number
            CHECK(get_be32(q + 64) == 1);      // number of links
        }
        return st;
    }

    uint32_t echo(const std::vector<uint8_t>& data) {
        Writer b;
        b.be16(4); b.be16(0);
        b.bytes(data.data(), data.size());
        std::vector<uint8_t> p;
        uint32_t st = xchg(0x000B, b.b, &p);
        if (st == ST_SUCCESS) {
            CHECK(p.size() == 4 + data.size());
            CHECK(std::memcmp(p.data() + 4, data.data(), data.size()) == 0);
        }
        return st;
    }

    uint32_t flush(const uint8_t fid[16]) {
        Writer b;
        b.be16(24); b.be16(0); b.be32(0);       // Reserved1(2)+Reserved2(4): FileId at offset 8
        b.bytes(fid, 16);
        std::vector<uint8_t> p;
        return xchg(0x0007, b.b, &p);
    }

    uint32_t tree_disconnect() {
        Writer b; b.be16(4); b.be16(0);
        std::vector<uint8_t> p;
        return xchg(0x0004, b.b, &p);
    }
    uint32_t logoff() {
        Writer b; b.be16(4); b.be16(0);
        std::vector<uint8_t> p;
        return xchg(0x0002, b.b, &p);
    }
};

// Deterministic inheritance-matrix write pattern (qtafs-inheritance-matrix.md §bench)
uint64_t matrix_word(uint64_t off, uint32_t s) {
    uint64_t k = off / 8, lba = off / 512;
    uint64_t b = (off / 65536) % 32;
    return ((uint64_t(s) + b) << 40) ^ ((lba + b) << 16) ^ k;
}
void fill_matrix(std::vector<uint8_t>& buf, uint32_t s) {
    size_t off = 0;
    for (; off + 8 <= buf.size(); off += 8) {
        uint64_t w = matrix_word(off, s);
        std::memcpy(buf.data() + off, &w, 8);
    }
    for (; off < buf.size(); ++off)
        buf[off] = uint8_t(matrix_word(off & ~uint64_t(7), s) >> (8 * (off & 7)));
}

constexpr uint32_t GENERIC_READ_ = 0x80000000, GENERIC_WRITE_ = 0x40000000, GENERIC_ALL_ = 0x10000000;
constexpr uint32_t DELETE_ = 0x00010000;
constexpr uint32_t DIR_FILE = 0x00000001, NON_DIR_FILE = 0x00000040, DELETE_ON_CLOSE = 0x00001000;

// one full connection handshake: negotiate + anonymous session + tree connect
void handshake(Smb2Client* c, const std::string& share) {
    CHECK(c->negotiate() == ST_SUCCESS);
    CHECK(c->session_setup_anon() == ST_SUCCESS);
    CHECK(c->tree_connect(share) == ST_SUCCESS);
}

} // namespace

int main() {
    const std::string export_dir = make_temp_dir("smbd-export");
    {
        SmbdOptions opts;
        opts.export_path = export_dir;
        opts.backend = "posix";
        opts.bind_ip = "127.0.0.1";
        opts.port = 0;
        Smb2Server server(std::move(opts));
        std::string err;
        CHECK(server.start(&err) == 0);
        const uint16_t port = server.port();
        CHECK(port != 0);
        std::cout << "ok: server started on 127.0.0.1:" << port << " backend=posix\n";

        const size_t payload_len = 131072 + 13;
        const uint32_t seed = 0x51;
        const uint64_t woff = 65533;

        Smb2Client* reused = nullptr;   // cycles 20..29 reuse one connection
        for (int cycle = 0; cycle < 30; ++cycle) {
            const bool fresh_conn = cycle < 20;
            Smb2Client* c = nullptr;
            Smb2Client owned(fresh_conn ? tcp_connect_port(port) : -1);
            if (fresh_conn) c = &owned;
            else if (cycle == 20) { reused = new Smb2Client(tcp_connect_port(port)); c = reused; }
            else c = reused;
            if (cycle == 20 || fresh_conn) handshake(c, "squfs");
            if (!fresh_conn && cycle != 20) {
                // re-connect the tree on the reused connection
                CHECK(c->tree_disconnect() == ST_SUCCESS);
                CHECK(c->tree_connect("squfs") == ST_SUCCESS);
            }

            const std::string fname = "cyc" + std::to_string(cycle) + ".bin";
            // CREATE -> CREATED; second CREATE -> COLLISION
            Smb2Client::CreateRes cr {};
            CHECK(c->create(fname, GENERIC_READ_ | GENERIC_WRITE_, 2 /*CREATE*/, 0, &cr) == ST_SUCCESS);
            CHECK(cr.action == 2 /*FILE_CREATED*/ && cr.eof == 0);
            CHECK(c->create(fname, GENERIC_READ_ | GENERIC_WRITE_, 2, 0, &cr) == ST_OBJECT_NAME_COLLISION);
            // WRITE full payload at unaligned offset + odd head chunk
            std::vector<uint8_t> payload(payload_len);
            fill_matrix(payload, seed + uint32_t(cycle));
            uint32_t written = 0;
            CHECK(c->write(cr.fid, woff, payload, &written) == ST_SUCCESS);
            CHECK(written == payload.size());
            std::vector<uint8_t> head(8191);
            fill_matrix(head, seed + 1000 + uint32_t(cycle));
            Smb2Client::CreateRes oc {};
            CHECK(c->create(fname, GENERIC_READ_ | GENERIC_WRITE_, 1 /*OPEN*/, 0, &oc) == ST_SUCCESS);
            CHECK(oc.action == 1 /*FILE_OPENED*/);
            CHECK(c->write(oc.fid, 0, head, &written) == ST_SUCCESS);
            CHECK(written == head.size());
            CHECK(c->flush(oc.fid) == ST_SUCCESS);
            // READ back byte-exact
            std::vector<uint8_t> got;
            CHECK(c->read(oc.fid, woff, payload.size(), &got) == ST_SUCCESS);
            CHECK(got == payload);
            CHECK(c->read(oc.fid, 0, head.size(), &got) == ST_SUCCESS);
            CHECK(got == head);
            CHECK(c->read(oc.fid, woff + payload.size(), 4096, &got) == ST_END_OF_FILE);
            // QUERY_INFO (FILE_ALL_INFORMATION): attributes, eof, file id
            uint64_t eof = 0, file_id = 0; uint32_t attrs = 0;
            CHECK(c->query_info_basic_standard(oc.fid, &eof, &file_id, &attrs) == ST_SUCCESS);
            CHECK(eof == woff + payload.size());
            CHECK(file_id != 0);
            CHECK((attrs & 0x10) == 0);          // not a directory
            // MKDIR via CREATE(DIRECTORY_FILE|OPEN_IF); multi-component create inside
            const std::string dname = "dir" + std::to_string(cycle);
            Smb2Client::CreateRes dc {};
            CHECK(c->create(dname, GENERIC_ALL_, 3 /*OPEN_IF*/, DIR_FILE, &dc) == ST_SUCCESS);
            CHECK((dc.attrs & 0x10) != 0);
            CHECK(c->create(dname + "\\inner.dat", GENERIC_READ_ | GENERIC_WRITE_, 2 /*CREATE*/, 0, &cr) == ST_SUCCESS);
            std::vector<uint8_t> small(4096);
            fill_matrix(small, seed + 2000 + uint32_t(cycle));
            CHECK(c->write(cr.fid, 0, small, &written) == ST_SUCCESS);
            CHECK(c->read(cr.fid, 0, small.size(), &got) == ST_SUCCESS);
            CHECK(got == small);
            CHECK(c->close(cr.fid) == ST_SUCCESS);
            // root listing: open the root directory by path "\"
            {
                Smb2Client::CreateRes rc {};
                CHECK(c->create("\\", GENERIC_READ_, 1 /*OPEN*/, DIR_FILE, &rc) == ST_SUCCESS);
                std::vector<Smb2Client::DirEnt> all;
                for (;;) {
                    std::vector<Smb2Client::DirEnt> page;
                    uint32_t st = c->query_dir(rc.fid, 0x25 /*ID_BOTH*/, all.empty() ? 0x01 : 0x00, 0, "*", 4096, &page);
                    if (st == ST_NO_MORE_FILES) break;
                    CHECK(st == ST_SUCCESS);
                    all.insert(all.end(), page.begin(), page.end());
                    if (page.empty()) break;
                }
                bool found_file = false, found_dir = false;
                for (const auto& e : all) {
                    if (e.name == fname) { found_file = true; CHECK(e.file_id != 0); CHECK((e.attrs & 0x10) == 0); }
                    if (e.name == dname) { found_dir = true; CHECK((e.attrs & 0x10) != 0); }
                }
                CHECK(found_file && found_dir);
                // single-entry + index-specified resume
                const size_t expect = size_t(cycle) + 2;   // cycN.bin + dir0..dirN
                std::vector<Smb2Client::DirEnt> one;
                CHECK(c->query_dir(rc.fid, 0x0C /*NAMES*/, 0x01 | 0x02, 0, "*", 4096, &one) == ST_SUCCESS);
                CHECK(one.size() == 1);
                CHECK(one[0].index == 0);
                std::vector<Smb2Client::DirEnt> two;
                CHECK(c->query_dir(rc.fid, 0x0C, 0x02, 0, "*", 4096, &two) == ST_SUCCESS);
                CHECK(two.size() == 1);
                CHECK(two[0].index == 1);
                size_t resumed = 2;   // entries 0 and 1 seen above
                uint32_t resume_from = 2;
                for (;;) {
                    std::vector<Smb2Client::DirEnt> rest;
                    uint32_t st = c->query_dir(rc.fid, 0x0C, 0x04 /*INDEX_SPECIFIED*/, uint32_t(resume_from), "*", 4096, &rest);
                    if (st == ST_NO_MORE_FILES) break;
                    CHECK(st == ST_SUCCESS);
                    CHECK(!rest.empty());
                    resume_from = rest.back().index + 1;
                    resumed += rest.size();
                }
                CHECK(resumed == expect);
                CHECK(c->close(rc.fid) == ST_SUCCESS);
            }
            // subdir listing finds inner.dat
            {
                std::vector<Smb2Client::DirEnt> ents;
                CHECK(c->query_dir(dc.fid, 0x25, 0x01, 0, "*.dat", 4096, &ents) == ST_SUCCESS);
                CHECK(ents.size() == 1 && ents[0].name == "inner.dat");
            }
            // negative: write/read on a directory handle, query_dir on a file handle
            {
                uint32_t w = 0;
                std::vector<uint8_t> one(1, 0xAB);
                CHECK(c->write(dc.fid, 0, one, &w) == ST_FILE_IS_A_DIRECTORY);
                std::vector<uint8_t> got2;
                CHECK(c->read(dc.fid, 0, 1, &got2) == ST_INVALID_PARAMETER);
                std::vector<Smb2Client::DirEnt> ents;
                CHECK(c->query_dir(oc.fid, 0x0C, 0x01, 0, "*", 4096, &ents) == ST_INVALID_PARAMETER);
            }
            // close dir handle; delete file via DELETE_ON_CLOSE
            CHECK(c->close(dc.fid) == ST_SUCCESS);
            Smb2Client::CreateRes del {};
            CHECK(c->create(fname, DELETE_, 1 /*OPEN*/, DELETE_ON_CLOSE, &del) == ST_SUCCESS);
            CHECK(c->close(del.fid) == ST_SUCCESS);
            // gone: OPEN -> NOT_FOUND
            Smb2Client::CreateRes gone {};
            CHECK(c->create(fname, GENERIC_READ_, 1 /*OPEN*/, 0, &gone) == ST_OBJECT_NAME_NOT_FOUND);
            // bad fid -> FILE_CLOSED; corrupt magic -> INVALID_HANDLE
            {
                uint8_t bad[16];
                std::memcpy(bad, oc.fid, 16);
                bad[0] ^= 0xFF;
                std::vector<uint8_t> got3;
                CHECK(c->read(bad, 0, 1, &got3) == ST_INVALID_HANDLE);
                bad[0] = oc.fid[0];
                bad[15] ^= 0x01;                 // valid codec, unknown open id
                CHECK(c->read(bad, 0, 1, &got3) == ST_FILE_CLOSED);
                Smb2Client::CreateRes dotdot {};
                CHECK(c->create("..\\evil", GENERIC_READ_, 1, 0, &dotdot) == ST_OBJECT_NAME_INVALID);
            }
            // echo
            std::vector<uint8_t> ping = {1, 2, 3, 4, 5, 6, 7, 8};
            CHECK(c->echo(ping) == ST_SUCCESS);
            CHECK(c->close(oc.fid) == ST_SUCCESS);
            if (fresh_conn) {
                CHECK(c->tree_disconnect() == ST_SUCCESS);
                CHECK(c->logoff() == ST_SUCCESS);
                close(c->fd);
            }
        }
        if (reused) {
            CHECK(reused->tree_disconnect() == ST_SUCCESS);
            CHECK(reused->logoff() == ST_SUCCESS);
            close(reused->fd);
            delete reused;
            reused = nullptr;
        }
        std::cout << "ok: 30 cycles NEGOTIATE/SESSION_SETUP/TREE_CONNECT/CREATE/WRITE/READ/QUERY_DIR/CLOSE/DELETE\n";

        // ---- 60-file paging + pattern filter + wrong share + unknown command ----
        {
            int fd = tcp_connect_port(port);
            Smb2Client c(fd);
            handshake(&c, "squfs");
            for (int i = 0; i < 60; ++i) {
                Smb2Client::CreateRes r {};
                CHECK(c.create("page" + std::to_string(i), GENERIC_READ_ | GENERIC_WRITE_, 2, 0, &r) == ST_SUCCESS);
                std::vector<uint8_t> blk(64, uint8_t(i));
                uint32_t w = 0;
                CHECK(c.write(r.fid, 0, blk, &w) == ST_SUCCESS);
                CHECK(c.close(r.fid) == ST_SUCCESS);
            }
            Smb2Client::CreateRes root {};
            CHECK(c.create("\\", GENERIC_READ_, 1, DIR_FILE, &root) == ST_SUCCESS);
            std::vector<Smb2Client::DirEnt> all;
            size_t pages = 0;
            for (;;) {
                std::vector<Smb2Client::DirEnt> page;
                uint32_t st = c.query_dir(root.fid, 0x01 /*DIRECTORY_INFO*/, pages == 0 ? 0x01 : 0x00, 0, "page*", 1200, &page);
                if (st == ST_NO_MORE_FILES) break;
                CHECK(st == ST_SUCCESS);
                ++pages;
                for (auto& e : page) CHECK(e.name.rfind("page", 0) == 0);
                all.insert(all.end(), page.begin(), page.end());
                if (page.empty()) break;
            }
            CHECK(all.size() == 60);
            CHECK(pages >= 2);
            // buffer too small for a single entry
            std::vector<Smb2Client::DirEnt> tiny;
            CHECK(c.query_dir(root.fid, 0x0C, 0x01, 0, "*", 8, &tiny) == ST_BUFFER_OVERFLOW);
            CHECK(c.close(root.fid) == ST_SUCCESS);
            // wrong share name
            CHECK(c.tree_connect("nosuch") == ST_BAD_NETWORK_NAME);
            // unknown command -> INVALID_DEVICE_REQUEST
            {
                Writer b; b.be16(4); b.be16(0);
                std::vector<uint8_t> p;
                CHECK(c.xchg(0x00FF, b.b, &p) == ST_INVALID_DEVICE_REQUEST);
            }
            // cleanup 60 files
            for (int i = 0; i < 60; ++i) {
                Smb2Client::CreateRes r {};
                CHECK(c.create("page" + std::to_string(i), DELETE_, 1, DELETE_ON_CLOSE, &r) == ST_SUCCESS);
                CHECK(c.close(r.fid) == ST_SUCCESS);
            }
            CHECK(c.tree_disconnect() == ST_SUCCESS);
            CHECK(c.logoff() == ST_SUCCESS);
            close(fd);
            std::cout << "ok: 60-entry paging across " << pages << " pages, pattern filter, negatives\n";
        }
        server.stop();
        std::cout << "ok: server stopped cleanly\n";
    }

    // ---- readonly export phase ----
    {
        const std::string ro_dir = make_temp_dir("smbd-ro");
        {   // seed one file directly
            int fd = ::open((ro_dir + "/seed.bin").c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
            CHECK(fd >= 0);
            std::vector<uint8_t> blk(4096);
            fill_pattern(blk.data(), blk.size(), 0x77);
            CHECK(::write(fd, blk.data(), blk.size()) == (ssize_t)blk.size());
            ::close(fd);
        }
        SmbdOptions opts;
        opts.export_path = ro_dir;
        opts.bind_ip = "127.0.0.1";
        opts.port = 0;
        opts.readonly = true;
        Smb2Server server(std::move(opts));
        std::string err;
        CHECK(server.start(&err) == 0);
        int fd = tcp_connect_port(server.port());
        Smb2Client c(fd);
        handshake(&c, "squfs");
        Smb2Client::CreateRes r {};
        CHECK(c.create("\\seed.bin", GENERIC_READ_, 1, 0, &r) == ST_SUCCESS);
        std::vector<uint8_t> got;
        CHECK(c.read(r.fid, 0, 4096, &got) == ST_SUCCESS);
        CHECK(got.size() == 4096);
        // mutations rejected with STATUS_MEDIA_WRITE_PROTECTED
        uint32_t w = 0;
        std::vector<uint8_t> one(1, 0x5A);
        CHECK(c.write(r.fid, 0, one, &w) == ST_MEDIA_WRITE_PROTECTED);
        Smb2Client::CreateRes x {};
        CHECK(c.create("newfile", GENERIC_READ_ | GENERIC_WRITE_, 2, 0, &x) == ST_MEDIA_WRITE_PROTECTED);
        CHECK(c.create("newfile2", DELETE_, 1, DELETE_ON_CLOSE, &x) == ST_MEDIA_WRITE_PROTECTED);
        CHECK(c.close(r.fid) == ST_SUCCESS);
        CHECK(c.tree_disconnect() == ST_SUCCESS);
        CHECK(c.logoff() == ST_SUCCESS);
        close(fd);
        server.stop();
        remove_tree(ro_dir);
        std::cout << "ok: readonly export rejects mutations with STATUS_MEDIA_WRITE_PROTECTED\n";
    }

    // ---- squfs stub backend phase: CREATE -> NOT_IMPLEMENTED ----
    {
        SmbdOptions opts;
        opts.export_path = "/unused";
        opts.backend = "squfs";
        opts.bind_ip = "127.0.0.1";
        opts.port = 0;
        Smb2Server server(std::move(opts));
        std::string err;
        CHECK(server.start(&err) == 0);
        int fd = tcp_connect_port(server.port());
        Smb2Client c(fd);
        handshake(&c, "squfs");
        Smb2Client::CreateRes r {};
        CHECK(c.create("anything", GENERIC_READ_ | GENERIC_WRITE_, 2, 0, &r) == ST_NOT_IMPLEMENTED);
        CHECK(c.tree_disconnect() == ST_SUCCESS);
        CHECK(c.logoff() == ST_SUCCESS);
        close(fd);
        server.stop();
        std::cout << "ok: squfs stub backend answers CREATE with STATUS_NOT_IMPLEMENTED (IExportFs contract)\n";
    }

    // ---- concurrent phase: 4 threads x 25 iterations (TSan workload, ADR-117) ----
    {
        SmbdOptions opts;
        opts.export_path = export_dir;
        opts.bind_ip = "127.0.0.1";
        opts.port = 0;
        Smb2Server server(std::move(opts));
        std::string err;
        CHECK(server.start(&err) == 0);
        const uint16_t port = server.port();
        auto worker = [&](int t) {
            for (int i = 0; i < 25; ++i) {
                int fd = tcp_connect_port(port);
                Smb2Client c(fd);
                handshake(&c, "squfs");
                const std::string name = "t" + std::to_string(t) + "i" + std::to_string(i) + ".tmp";
                Smb2Client::CreateRes r {};
                CHECK(c.create(name, GENERIC_READ_ | GENERIC_WRITE_, 2, 0, &r) == ST_SUCCESS);
                std::vector<uint8_t> blk(8192);
                fill_matrix(blk, uint32_t(0x1000 + t * 100 + i));
                uint32_t w = 0;
                CHECK(c.write(r.fid, 0, blk, &w) == ST_SUCCESS);
                CHECK(w == blk.size());
                std::vector<uint8_t> got;
                CHECK(c.read(r.fid, 0, blk.size(), &got) == ST_SUCCESS);
                CHECK(got == blk);
                std::vector<Smb2Client::DirEnt> ents;
                CHECK(c.query_dir(r.fid, 0x0C, 0x01, 0, "t" + std::to_string(t) + "*", 8192, &ents) == ST_INVALID_PARAMETER);
                CHECK(c.close(r.fid) == ST_SUCCESS);
                Smb2Client::CreateRes d {};
                CHECK(c.create(name, DELETE_, 1, DELETE_ON_CLOSE, &d) == ST_SUCCESS);
                CHECK(c.close(d.fid) == ST_SUCCESS);
                CHECK(c.tree_disconnect() == ST_SUCCESS);
                CHECK(c.logoff() == ST_SUCCESS);
                close(fd);
            }
        };
        std::vector<std::thread> ths;
        for (int t = 0; t < 4; ++t) ths.emplace_back(worker, t);
        for (auto& th : ths) th.join();
        server.stop();
        std::cout << "ok: 4-thread concurrent create/write/read/delete over separate connections\n";
    }

    remove_tree(export_dir);
    std::cout << "TEST-SMBD-SUMMARY: ALL PASS\n";
    return 0;
}
