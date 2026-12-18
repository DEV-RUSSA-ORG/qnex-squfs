// SPDX-License-Identifier: GPL-3.0
// polygon tool (stage7) — standalone NFSv3 load generator / smoke client.
// Mirrors the hand-rolled XDR client of tests/test_nfsd.cpp; no squfs deps.
// One thread = one physical flow; a flow executes one or more logical
// session-points (--points) sequentially, each point = its own file
// "sess-<plane>-<cell>-<point>.dat" inside the export.
//
// Profiles: seq     sequential large-block write+read (HPC/AI)
//           append  monotonically increasing offset stream (AI/CCTV)
//           rand    random small-block mixed rw (OLTP)
//           backup  sequential write + read-verify of earlier blocks
//
// Usage: nfs_load --host H --port P --export / --threads N --points M ...
//                 --profile seq|append|rand|backup --block BYTES --range BYTES ...
//                 [--seed N] [--verify] [--tag S] [--json OUT]
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

static void die(const char* m) { std::fprintf(stderr, "nfs_load: %s\n", m); std::exit(2); }

static uint32_t g_be32(const uint8_t* p) { return (uint32_t(p[0])<<24)|(uint32_t(p[1])<<16)|(uint32_t(p[2])<<8)|p[3]; }
static uint64_t g_be64(const uint8_t* p) { return (uint64_t(g_be32(p))<<32)|g_be32(p+4); }
static void p_be32(uint8_t* p, uint32_t v){ p[0]=v>>24; p[1]=v>>16; p[2]=v>>8; p[3]=v; }
static void p_be64(uint8_t* p, uint64_t v){ p_be32(p,uint32_t(v>>32)); p_be32(p+4,uint32_t(v)); }

struct XdrW {
    std::vector<uint8_t> b;
    void u32(uint32_t v){ size_t o=b.size(); b.resize(o+4); p_be32(b.data()+o,v); }
    void u64(uint64_t v){ size_t o=b.size(); b.resize(o+8); p_be64(b.data()+o,v); }
    void raw(const uint8_t* d,size_t l){ b.insert(b.end(),d,d+l); while(b.size()&3u) b.push_back(0); }
    void opaque(const uint8_t* d,size_t l){ u32(uint32_t(l)); raw(d,l); }
    void str(const std::string& s){ opaque(reinterpret_cast<const uint8_t*>(s.data()),s.size()); }
};
struct XdrR {
    const uint8_t* p; size_t n, off=0;
    XdrR(const uint8_t* d,size_t l):p(d),n(l){}
    bool u32(uint32_t& v){ if(off+4>n) return false; v=g_be32(p+off); off+=4; return true; }
    bool u64(uint64_t& v){ if(off+8>n) return false; v=g_be64(p+off); off+=8; return true; }
    bool opaque(std::vector<uint8_t>& out){ uint32_t l; if(!u32(l)||off+l>n) return false;
        out.assign(p+off,p+off+l); off+=(l+3u)&~3u; return off<=n; }
    bool skip(size_t bytes){ if(off+bytes>n) return false; off+=bytes; return true; }
};

static int read_full(int fd, void* buf, size_t n){
    uint8_t* p=(uint8_t*)buf; size_t g=0;
    while(g<n){ ssize_t r=read(fd,p+g,n-g); if(r<=0) return -1; g+=size_t(r);} return 0;
}
static int write_full(int fd, const void* buf, size_t n){
    const uint8_t* p=(const uint8_t*)buf; size_t s=0;
    while(s<n){ ssize_t w=write(fd,p+s,n-s); if(w<=0) return -1; s+=size_t(w);} return 0;
}

static uint64_t matrix_word(uint64_t off, uint32_t s){
    uint64_t k=off/8, lba=off/512, b=(off/65536)%32;
    return ((uint64_t(s)+b)<<40)^((lba+b)<<16)^k;
}
static void fill_matrix(std::vector<uint8_t>& buf, uint64_t base, uint32_t s){
    for(size_t i=0;i<buf.size();i+=8){ uint64_t w=matrix_word(base+i,s); std::memcpy(buf.data()+i,&w,std::min<size_t>(8,buf.size()-i)); }
}
static bool check_matrix(const std::vector<uint8_t>& buf, uint64_t base, uint32_t s){
    for(size_t i=0;i+8<=buf.size();i+=8){ uint64_t w; std::memcpy(&w,buf.data()+i,8); if(w!=matrix_word(base+i,s)) return false; }
    return true;
}

struct Rpc {
    int fd; uint32_t xid=0;
    explicit Rpc(int f):fd(f){}
    XdrR call(uint32_t prog,uint32_t vers,uint32_t proc,const XdrW& args,std::vector<uint8_t>& st){
        XdrW w; uint32_t x=++xid;
        w.u32(x); w.u32(0); w.u32(2); w.u32(prog); w.u32(vers); w.u32(proc);
        // AUTH_UNIX credential (flavor 1): kernel nfsd with sec=sys rejects AUTH_NONE
        // (ЭТАП 7 ФАЗА 4 finding); squfs-nfsd accepts both.
        XdrW cr; cr.u32(0); cr.str("nfsload"); cr.u32(0); cr.u32(0); cr.u32(0); // stamp,name,uid=0,gid=0,no aux
        w.u32(1); w.u32(uint32_t(cr.b.size()));
        w.b.insert(w.b.end(),cr.b.begin(),cr.b.end());
        w.u32(0); w.u32(0); // verifier AUTH_NONE
        w.b.insert(w.b.end(),args.b.begin(),args.b.end());
        uint8_t rm[4]; p_be32(rm,0x80000000u|uint32_t(w.b.size()));
        if(getenv("NFS_DBG")){ std::fprintf(stderr,"[rm] frag=%08x body(%zu):",g_be32(rm),w.b.size()); for(size_t i=0;i<w.b.size();++i) std::fprintf(stderr,"%02x",w.b[i]); std::fprintf(stderr,"\n"); }
        if(write_full(fd,rm,4)||write_full(fd,w.b.data(),w.b.size())) die("rpc write");
        uint8_t rrm[4];
        if(read_full(fd,rrm,4)) die("rpc read rm");
        uint32_t mlen=g_be32(rrm)&0x7fffffffu;
        if(mlen<24||mlen>64*1024*1024) die("rpc reply len");
        st.resize(mlen);
        if(read_full(fd,st.data(),mlen)) die("rpc read body");
        XdrR r(st.data(),mlen);
        uint32_t rx,mt,rs,vf,vl,as;
        if(!r.u32(rx)||!r.u32(mt)||!r.u32(rs)||!r.u32(vf)||!r.u32(vl)||!r.u32(as)) die("rpc reply hdr");
        if(rx!=x||mt!=1||rs!=0||as!=0)
            die((std::string("rpc reply rejected: rx=")+std::to_string(rx)+" x="+std::to_string(x)+
                 " mt="+std::to_string(mt)+" rs="+std::to_string(rs)+" as="+std::to_string(as)+
                 " vf="+std::to_string(vf)+" vl="+std::to_string(vl)+
                 " prog="+std::to_string(prog)+" vers="+std::to_string(vers)+" proc="+std::to_string(proc)).c_str());
        if(!r.skip((vl+3u)&~3u)) die("rpc verf skip");
        return XdrR(st.data()+r.off, mlen-r.off);
    }
};

static int tcp_connect(const char* ip, uint16_t port){
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
    if(fd<0) die("socket");
    // Kernel nfsd rejects root AUTH_UNIX creds from non-reserved ports for
    // requests without export context (ФАЗА 4 finding); bind a privileged
    // source port when permitted (root in the phase4 container). Non-root
    // callers (squfs-nfsd matrix on ai.lan) fall back to an ephemeral port.
    sockaddr_in la{}; la.sin_family=AF_INET; la.sin_addr.s_addr=htonl(INADDR_ANY);
    for(int p=1023;p>=512;--p){
        la.sin_port=htons(uint16_t(p));
        if(bind(fd,(sockaddr*)&la,sizeof(la))==0) break;
    }
    sockaddr_in sa{}; sa.sin_family=AF_INET; sa.sin_port=htons(port);
    if(inet_pton(AF_INET,ip,&sa.sin_addr)!=1) die("bad --host");
    if(connect(fd,(sockaddr*)&sa,sizeof(sa))){ std::fprintf(stderr,"nfs_load: connect %s:%u failed\n",ip,port); std::exit(1);}
    return fd;
}

enum : uint32_t { NFS3_OK=0, NFS3ERR_NOENT=2 };
constexpr uint32_t PROG_NFS=100003, PROG_MNT=100005;
constexpr uint32_t NFSPROC_READ=6, NFSPROC_WRITE=7, NFSPROC_CREATE=8, NFSPROC_LOOKUP=3, NFSPROC_COMMIT=21;

static void put_fh(XdrW& w, const std::vector<uint8_t>& fh){ w.opaque(fh.data(),fh.size()); }
static void put_sattr3_mode(XdrW& w, uint32_t mode){ w.u32(1); w.u32(mode); w.u32(0); w.u32(0); w.u32(0); w.u32(0); w.u32(0); }

struct Ctx {
    std::string host; uint16_t port; uint16_t mount_port; std::string export_path;
    int threads; long points; std::string profile, tag;
    uint32_t block; uint64_t range; uint32_t seed; bool verify;
};

struct Stats {
    std::atomic<uint64_t> bytes{0}, ops{0}, errors{0}, mismatches{0};
    std::atomic<uint64_t> rd_bytes{0}, wr_bytes{0};
};

static bool nfs_lookup(Rpc& r, const std::vector<uint8_t>& dir, const std::string& name,
                       std::vector<uint8_t>& fh_out, std::vector<uint8_t>& st){
    XdrW a; put_fh(a,dir); a.str(name);
    XdrR rep=r.call(PROG_NFS,3,NFSPROC_LOOKUP,a,st);
    uint32_t stv; if(!rep.u32(stv)) die("lookup res");
    if(stv!=NFS3_OK) return false;
    std::vector<uint8_t> obj; if(!rep.opaque(obj)) die("lookup fh");
    fh_out=obj; return true;
}
static bool nfs_create(Rpc& r, const std::vector<uint8_t>& dir, const std::string& name,
                       std::vector<uint8_t>& fh_out, std::vector<uint8_t>& st){
    XdrW a; put_fh(a,dir); a.str(name); a.u32(0); put_sattr3_mode(a,0666); // createmode3=UNCHECKED
    XdrR rep=r.call(PROG_NFS,3,NFSPROC_CREATE,a,st);
    uint32_t stv; if(!rep.u32(stv)) die("create res");
    if(stv!=NFS3_OK) return false;
    uint32_t has_fh; if(!rep.u32(has_fh)||has_fh!=1) die("create fh flag");
    std::vector<uint8_t> obj; if(!rep.opaque(obj)) die("create fh");
    fh_out=obj; return true;
}
// single WRITE3 rpc; returns bytes written (partial legal) or -errno-ish (=-stv)
static long nfs_write_once(Rpc& r, const std::vector<uint8_t>& fh, uint64_t off,
                           const uint8_t* data, uint32_t len, std::vector<uint8_t>& st){
    XdrW a; put_fh(a,fh); a.u64(off); a.u32(len); a.u32(2); a.opaque(data,len); // stable=FILE_SYNC
    XdrR rep=r.call(PROG_NFS,3,NFSPROC_WRITE,a,st);
    if(getenv("NFS_DBG")){ std::fprintf(stderr,"[raw] len=%zu:",st.size()); for(size_t i=0;i<st.size()&&i<80;i++) std::fprintf(stderr,"%02x",st[i]); std::fprintf(stderr,"\n"); }
    uint32_t stv; if(!rep.u32(stv)) die("write res");
    if(stv!=NFS3_OK) return -long(stv?stv:0xbad);
    uint32_t present; if(!rep.u32(present)) die("write wcc1");
    if(present && !rep.skip(24)) die("write wcc2"); // pre_op_attr: size(8)+mtime(8)+ctime(8)
    if(!rep.u32(present)) die("write post");
    if(present && !rep.skip(84)) die("write fattr");
    uint32_t count, committed; if(!rep.u32(count)||!rep.u32(committed)) die("write cnt");
    if(!rep.skip(8)) die("write verf");
    return long(count);
}
static int nfs_write_full(Rpc& r, const std::vector<uint8_t>& fh, uint64_t off,
                          const std::vector<uint8_t>& data, std::vector<uint8_t>& st){
    uint64_t o=off; uint64_t left=data.size();
    while(left){
        long w=nfs_write_once(r,fh,o,data.data()+(o-off),uint32_t(left),st);
        if(w<=0) return -1;
        o+=uint64_t(w); left-=uint64_t(w);
    }
    return 0;
}
// single READ3 rpc; returns bytes read into out (appended; short legal) or -1
static long nfs_read_once(Rpc& r, const std::vector<uint8_t>& fh, uint64_t off, uint32_t count,
                          std::vector<uint8_t>& out, std::vector<uint8_t>& st){
    XdrW a; put_fh(a,fh); a.u64(off); a.u32(count);
    XdrR rep=r.call(PROG_NFS,3,NFSPROC_READ,a,st);
    uint32_t stv; if(!rep.u32(stv)) die("read res");
    if(stv!=NFS3_OK) return -1;
    uint32_t present; if(!rep.u32(present)) die("read post");
    if(present && !rep.skip(84)) die("read fattr");
    uint32_t rc, eof; if(!rep.u32(rc)||!rep.u32(eof)) die("read cnt");
    std::vector<uint8_t> d; if(!rep.opaque(d)) die("read data");
    out.insert(out.end(),d.begin(),d.end());
    return long(d.size());
}
static int nfs_read_full(Rpc& r, const std::vector<uint8_t>& fh, uint64_t off, uint32_t count,
                         std::vector<uint8_t>& out, std::vector<uint8_t>& st){
    out.clear();
    uint64_t o=off;
    while(out.size()<count){
        long n=nfs_read_once(r,fh,o,count-uint32_t(out.size()),out,st);
        if(n<0) return -1;
        if(n==0) break;
        o+=uint64_t(n);
    }
    return out.size()==count?0:-1;
}

static uint64_t now_s(){
    using namespace std::chrono;
    return duration_cast<seconds>(steady_clock::now().time_since_epoch()).count();
}

static void run_point(const Ctx& c_, long point_idx, Stats& S){
    Ctx c=c_;
    if(!c.mount_port) c.mount_port=c.port;
    int fd=tcp_connect(c.host.c_str(),c.mount_port);
    Rpc rpc(fd);
    std::vector<uint8_t> st;
    // MNT (mountd on its own port for kernel-NFS; squfs-nfsd serves it on the same port)
    {
        XdrW a; a.str(c.export_path);
        XdrR rep=rpc.call(PROG_MNT,3,1,a,st);
        uint32_t stv; if(!rep.u32(stv)||stv!=0) die("MNT refused");
        std::vector<uint8_t> probe; if(!rep.opaque(probe)) die("MNT fh");
        st.clear();
        close(fd);
        fd=tcp_connect(c.host.c_str(),c.port);
        rpc=Rpc(fd);
        std::vector<uint8_t> root;
        if(c.mount_port==c.port){
            // squfs-nfsd serves MOUNT on the NFS port: re-MNT there (historic flow)
            XdrW a2; a2.str(c.export_path);
            XdrR rep2=rpc.call(PROG_MNT,3,1,a2,st);
            uint32_t st2; if(!rep2.u32(st2)||st2!=0) die("MNT2 refused");
            if(!rep2.opaque(root)) die("MNT2 fh");
        } else {
            // kernel-NFS: mountd answered on its own port; the fh from MNT is the
            // root handle for NFS calls on c.port (re-MNT there = PROG_MISMATCH,
            // kernel nfsd has no MOUNT program — ЭТАП 7 ФАЗА 4 finding).
            root=probe;
        }
        std::string name="sess-"+c.tag+"-"+std::to_string(point_idx)+".dat";
        std::vector<uint8_t> fhfile;
        if(!nfs_lookup(rpc,root,name,fhfile,st)){
            if(!nfs_create(rpc,root,name,fhfile,st)) die("CREATE failed");
        }
        uint32_t s=c.seed+uint32_t(point_idx)*2654435761u;
        std::vector<uint8_t> buf(c.block);
        uint64_t done=0;
        uint64_t t0=now_s();
        if(c.profile=="seq"||c.profile=="backup"){
            for(uint64_t off=0; off<c.range; off+=c.block){
                fill_matrix(buf,off,s);
                if(nfs_write_full(rpc,fhfile,off,buf,st)!=0){ S.errors++; break; }
                S.bytes+=buf.size(); S.wr_bytes+=buf.size(); S.ops++;
                if(c.profile=="backup" && off>0 && ((off/c.block)&7)==0){
                    uint64_t roff=((off/c.block)/2)*c.block;
                    std::vector<uint8_t> rd;
                    if(nfs_read_full(rpc,fhfile,roff,c.block,rd,st)!=0){ S.errors++; }
                    else { S.rd_bytes+=rd.size();
                           if(c.verify && !check_matrix(rd,roff,s)) S.mismatches++; }
                }
                done=off+c.block;
            }
            if(c.profile=="seq"){
                for(uint64_t off=0; off<done; off+=c.block){
                    std::vector<uint8_t> rd;
                    if(nfs_read_full(rpc,fhfile,off,c.block,rd,st)!=0){ S.errors++; continue; }
                    S.rd_bytes+=rd.size();
                    if(c.verify && !check_matrix(rd,off,s)) S.mismatches++;
                    S.ops++;
                }
            }
        } else if(c.profile=="append"){
            uint64_t off=0;
            while(off<c.range){
                fill_matrix(buf,off,s);
                if(nfs_write_full(rpc,fhfile,off,buf,st)!=0){ S.errors++; break; }
                S.bytes+=buf.size(); S.wr_bytes+=buf.size(); S.ops++;
                off+=c.block;
            }
        } else if(c.profile=="rand"){
            uint64_t n=c.range/c.block;
            std::vector<uint64_t> widx; // written block indices (rand reads only from written set)
            uint64_t x=0x9e3779b97f4a7c15ull ^ (uint64_t(s)<<32) ^ uint64_t(point_idx);
            for(uint64_t i=0;i<n;i++){
                x^=x<<13; x^=x>>7; x^=x<<17;
                uint64_t off=(x%n)*c.block;
                if(((x>>32)&0xff)<178 || widx.empty()){ // ~70% write
                    fill_matrix(buf,off,s);
                    if(nfs_write_full(rpc,fhfile,off,buf,st)!=0){ S.errors++; continue; }
                    widx.push_back((x%n));
                    S.bytes+=buf.size(); S.wr_bytes+=buf.size();
                } else {
                    off=widx[x % widx.size()]*c.block; // read only a written block
                    std::vector<uint8_t> rd;
                    if(nfs_read_full(rpc,fhfile,off,c.block,rd,st)!=0){ S.errors++; continue; }
                    S.bytes+=rd.size(); S.rd_bytes+=rd.size();
                    if(c.verify && rd.size()==c.block && !check_matrix(rd,off,s)) S.mismatches++;
                }
                S.ops++;
            }
        }
        (void)t0;
    }
    close(fd);
}

int main(int argc, char** argv){
    Ctx c; c.host="127.0.0.1"; c.port=2049; c.mount_port=0; c.export_path="/"; c.threads=4; c.points=8;
    c.profile="seq"; c.block=1024*1024; c.range=64ull*1024*1024; c.seed=0x51; c.verify=false; c.tag="nfs";
    std::string json_out;
    for(int i=1;i<argc;i++){
        std::string k=argv[i];
        auto next=[&](){ if(i+1>=argc) die("missing value"); return std::string(argv[++i]); };
        if(k=="--host") c.host=next();
        else if(k=="--port") c.port=uint16_t(std::atoi(next().c_str()));
        else if(k=="--mount-port") c.mount_port=uint16_t(std::atoi(next().c_str()));
        else if(k=="--export") c.export_path=next();
        else if(k=="--threads") c.threads=std::atoi(next().c_str());
        else if(k=="--points") c.points=std::atol(next().c_str());
        else if(k=="--profile") c.profile=next();
        else if(k=="--block") c.block=uint32_t(std::strtoul(next().c_str(),nullptr,0));
        else if(k=="--range") c.range=std::strtoull(next().c_str(),nullptr,0);
        else if(k=="--seed") c.seed=uint32_t(std::strtoul(next().c_str(),nullptr,0));
        else if(k=="--verify") c.verify=true;
        else if(k=="--tag") c.tag=next();
        else if(k=="--json") json_out=next();
        else { std::fprintf(stderr,"nfs_load: unknown arg %s\n",k.c_str()); return 2; }
    }
    if(c.block==0||c.range==0||c.block>c.range) die("bad --block/--range");
    Stats S;
    std::atomic<long> next_point{0};
    auto worker=[&](){
        for(;;){ long p=next_point.fetch_add(1); if(p>=c.points) break; run_point(c,p,S); }
    };
    uint64_t t0=now_s();
    std::vector<std::thread> tv;
    for(int i=0;i<c.threads;i++) tv.emplace_back(worker);
    for(auto& t:tv) t.join();
    uint64_t dt=now_s()-t0; if(dt==0) dt=1;
    double mbps=double(S.bytes.load())/1048576.0/double(dt);
    std::string prof=c.profile;
    std::string summary=std::string("{\"tool\":\"nfs_load\",\"tag\":\"")+c.tag+"\",\"profile\":\""+prof+
        "\",\"points\":"+std::to_string(c.points)+",\"threads\":"+std::to_string(c.threads)+
        ",\"bytes\":"+std::to_string(S.bytes.load())+",\"rd_bytes\":"+std::to_string(S.rd_bytes.load())+
        ",\"wr_bytes\":"+std::to_string(S.wr_bytes.load())+",\"ops\":"+std::to_string(S.ops.load())+
        ",\"errors\":"+std::to_string(S.errors.load())+",\"mismatches\":"+std::to_string(S.mismatches.load())+
        ",\"seconds\":"+std::to_string(dt)+",\"mbps\":"+std::to_string(mbps)+"}";
    std::fprintf(stdout,"%s\n",summary.c_str());
    if(!json_out.empty()){ FILE* f=fopen(json_out.c_str(),"w"); if(f){ fputs(summary.c_str(),f); fputc('\n',f); fclose(f);} }
    return (S.errors.load()||S.mismatches.load())?1:0;
}
