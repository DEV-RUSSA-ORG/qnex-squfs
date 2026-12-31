// SPDX-License-Identifier: GPL-3.0
// polygon tool (stage7) — standalone iSCSI load generator (user-space RFC 3720
// initiator, no root needed; kernel iscsiadm equivalent for the polygon).
// One thread = one physical iSCSI session (own login/TCP); a session executes
// one or more logical session-points sequentially; each point owns an LBA
// window [point*window, (point+1)*window) of the LUN.
// Profiles match nfs_load/smb_load: seq | append | rand | backup.
//
// Usage: iscsi_load --host H --port P --threads N --points M ...
//                   --profile seq|append|rand|backup --window-blocks N ...
//                   [--block BYTES] [--verify] [--seed N] [--tag S] [--json OUT]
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
#include <signal.h>
#include <thread>
#include <unistd.h>
#include <vector>

static void die(const char* m){ std::fprintf(stderr,"iscsi_load: %s\n",m); std::exit(2); }
static void put_be32(uint8_t* p, uint32_t v){ p[0]=v>>24; p[1]=v>>16; p[2]=v>>8; p[3]=v; }

static int read_full_to(int fd, void* buf, size_t n, int ms){
    if(ms<120000) ms=120000;
    uint8_t* p=(uint8_t*)buf; size_t g=0;
    auto t0=std::chrono::steady_clock::now();
    while(g<n){
        ssize_t r=read(fd,p+g,n-g);
        if(r<=0) return -1;
        g+=size_t(r);
        if(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-t0).count()>ms) return -1;
    }
    return 0;
}
static int write_full_to(int fd, const void* buf, size_t n, int ms){
    if(ms<120000) ms=120000;
    const uint8_t* p=(const uint8_t*)buf; size_t s=0;
    auto t0=std::chrono::steady_clock::now();
    while(s<n){
        ssize_t w=write(fd,p+s,n-s);
        if(w<=0) return -1;
        s+=size_t(w);
        if(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-t0).count()>ms) return -1;
    }
    return 0;
}

constexpr uint8_t SCSI_OP_READ_CAPACITY_10=0x25, SCSI_OP_WRITE_10=0x2A,
                  SCSI_OP_READ_10=0x28, SCSI_OP_SYNCHRONIZE_CACHE=0x35,
                  SCSI_OP_SERVICE_ACTION_IN_16=0x9E;
constexpr uint8_t SCSI_ST_GOOD=0;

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

struct Ini {
    int fd=-1; uint64_t seq_=0;
    // Transport failure (timeout/short IO) poisons the request/response stream:
    // a late response would desync every following exchange on this connection
    // (ЭТАП 7 it10 finding: mismatches from a sibling slot after 15 s timeouts
    // under CPU starvation). The session must be re-established before reuse.
    void poison(){ if(fd>=0){ close(fd); fd=-1; } }
    bool alive() const { return fd>=0; }
    int connect_to(const char* ip, uint16_t port, int ms){
        if(ms<10000) ms=10000;
        fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
        if(fd<0) return -1;
        sockaddr_in sa{}; sa.sin_family=AF_INET; sa.sin_port=htons(port);
        if(inet_pton(AF_INET,ip,&sa.sin_addr)!=1) return -1;
        struct timeval tv; tv.tv_sec=ms/1000; tv.tv_usec=(ms%1000)*1000;
        setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
        setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
        return connect(fd,(sockaddr*)&sa,sizeof(sa));
    }
    ~Ini(){ if(fd>=0) close(fd); }
    int login(){
        uint8_t bhs[48]={0};
        bhs[0]=0x43; bhs[1]=0x07; bhs[16]=0x01;
        const char* keys="AuthMethod=None\0HeaderDigest=None\0DataDigest=None\0";
        const uint32_t kl=(uint32_t)std::strlen(keys)+1;
        bhs[4]=kl>>16; bhs[5]=kl>>8; bhs[6]=kl;
        if(write_full_to(fd,bhs,48,3000)||write_full_to(fd,keys,kl,3000)) return -1;
        uint8_t rbhs[48];
        if(read_full_to(fd,rbhs,48,3000)) return -1;
        if(rbhs[0]!=0x23||rbhs[36]!=0||rbhs[37]!=0) return -1;
        const uint32_t al=((uint32_t)rbhs[4]<<16)|((uint32_t)rbhs[5]<<8)|rbhs[6];
        std::vector<uint8_t> dump(al?al:1);
        if(al&&read_full_to(fd,dump.data(),al,3000)) return -1;
        return 0;
    }
    uint8_t scsi(const uint8_t* cdb, const uint8_t* wdata, size_t wlen, std::vector<uint8_t>& rdata){
        uint8_t bhs[48]={0};
        bhs[0]=0x01; bhs[1]=0x80;
        bhs[16]=(uint8_t)(0x02<<6);
        bhs[19]=(uint8_t)(++seq_);
        put_be32(bhs+20,(uint32_t)(wlen?wlen:262144));
        std::memcpy(bhs+32,cdb,16);
        if(wlen) put_be32(bhs+8,(uint32_t)wlen);
        if(write_full_to(fd,bhs,48,5000)){ poison(); return 0xff; }
        if(wlen&&write_full_to(fd,wdata,wlen,15000)){ poison(); return 0xff; }
        uint8_t rbhs[48];
        if(read_full_to(fd,rbhs,48,15000)){ poison(); return 0xff; }
        const uint32_t rl=((uint32_t)rbhs[4]<<16)|((uint32_t)rbhs[5]<<8)|rbhs[6];
        rdata.assign(rl,0);
        if(rl&&read_full_to(fd,rdata.data(),rl,15000)){ poison(); return 0xff; }
        return rbhs[2];
    }
    int logout(){
        uint8_t bhs[48]={0};
        bhs[0]=0x06; bhs[19]=(uint8_t)(++seq_);
        if(write_full_to(fd,bhs,48,3000)) return -1;
        uint8_t rbhs[48];
        if(read_full_to(fd,rbhs,48,3000)) return -1;
        return rbhs[0]==0x26?0:-1;
    }
    static void cdb_lba(uint8_t* cdb, uint32_t lba){ cdb[2]=lba>>24; cdb[3]=lba>>16; cdb[4]=lba>>8; cdb[5]=lba; }
};

struct Ctx {
    std::string host, profile, tag;
    uint16_t port; int threads; long points;
    uint32_t window_blocks; uint32_t block; uint32_t seed; bool verify;
    bool write_verify = false;        // immediate readback after each write chunk (ЭТАП 7 debug)
    uint64_t plane_offset_blocks = 0; // disjoint LBA span per profile (matrix cross-profile geometry)
};
struct Stats {
    std::atomic<uint64_t> bytes{0}, ops{0}, errors{0}, mismatches{0}, rd_bytes{0}, wr_bytes{0};
    std::atomic<uint64_t> wr_mismatches{0}; // write_verify failures (write-side vs read-side split)
    std::atomic<uint64_t> reconnects{0};    // session re-establishments after transport poison
};

static void run_point(const Ctx& c, long point_idx, Stats& S){
    Ini ini;
    if(ini.connect_to(c.host.c_str(),c.port,3000)){ S.errors++; return; }
    if(ini.login()){ S.errors++; return; }
    uint8_t cdb[16]={0};
    cdb[0]=SCSI_OP_READ_CAPACITY_10;
    std::vector<uint8_t> r;
    if(ini.scsi(cdb,nullptr,0,r)!=SCSI_ST_GOOD||r.size()!=8){ S.errors++; return; }
    uint32_t last=((uint32_t)r[0]<<24)|((uint32_t)r[1]<<16)|((uint32_t)r[2]<<8)|r[3];
    uint64_t total;
    if(last==0xFFFFFFFFu){ // LUN > 2 TiB: READ CAPACITY(16)
        std::memset(cdb,0,16);
        cdb[0]=SCSI_OP_SERVICE_ACTION_IN_16; cdb[1]=0x10; cdb[13]=32;
        std::vector<uint8_t> r16;
        if(ini.scsi(cdb,nullptr,0,r16)!=SCSI_ST_GOOD||r16.size()<12){ S.errors++; return; }
        uint64_t last16=0;
        for(int i=0;i<8;i++) last16=(last16<<8)|r16[i];
        total=last16+1;
    } else total=uint64_t(last)+1;
    const uint32_t nblk=c.block/512;
    if(c.block==0||c.block%512||nblk==0||nblk>65535) die("--block must be 512..33423360, multiple of 512");
    const uint64_t guard=655360/512; // SQUFS01 metadata region (superblocks+WAL) in LBAs
    const uint64_t win=std::min<uint64_t>(c.window_blocks, total>guard+1?total-guard:total);
    const uint64_t poff=std::min<uint64_t>(c.plane_offset_blocks, total>guard+1?total-guard-1:0);
    const uint64_t span=(win&&total>guard+poff+win)?total-guard-poff-win:1;
    const uint64_t base=guard+poff+(((uint64_t)point_idx*win)%span);
    const uint32_t s=c.seed+uint32_t(point_idx)*2654435761u;
    const uint64_t range=win*512;
    std::vector<uint8_t> buf(c.block);

    auto ensure=[&]()->int{ // re-establish the session after a transport poison
        if(ini.alive()) return 0;
        S.reconnects++;
        if(ini.connect_to(c.host.c_str(),c.port,3000)||ini.login()){ ini.poison(); return -1; }
        return 0;
    };
    auto wr=[&](uint64_t off)->int{
        if(ensure()) return -1;
        // squfs-target caps per-command Data-Out at 256 KiB (drops conn beyond)
        for(uint64_t done=0; done<buf.size(); done+=256*1024){
            uint64_t chunk=std::min<uint64_t>(256*1024, buf.size()-done);
            uint32_t cnblk=uint32_t(chunk/512);
            fill_matrix(buf,off+done,s); // buf[j] = pattern(off+done+j); write from buffer start
            std::memset(cdb,0,16);
            cdb[0]=SCSI_OP_WRITE_10; Ini::cdb_lba(cdb,uint32_t((off+done)/512));
            cdb[7]=uint8_t(cnblk>>8); cdb[8]=uint8_t(cnblk);
            if(ini.scsi(cdb,buf.data(),chunk,r)!=SCSI_ST_GOOD) return -1;
            if(c.write_verify){ // immediate readback of the chunk just written
                std::memset(cdb,0,16);
                cdb[0]=SCSI_OP_READ_10; Ini::cdb_lba(cdb,uint32_t((off+done)/512));
                cdb[7]=uint8_t(cnblk>>8); cdb[8]=uint8_t(cnblk);
                std::vector<uint8_t> part;
                if(ini.scsi(cdb,nullptr,0,part)!=SCSI_ST_GOOD||part.size()!=chunk){ S.errors++; return -1; }
                bool ok=std::equal(part.begin(),part.end(),buf.begin());
                if(!ok&&S.wr_mismatches.fetch_add(1)<3){
                    for(size_t i=0;i<part.size();i+=8){
                        uint64_t g,w; std::memcpy(&g,part.data()+i,8); std::memcpy(&w,buf.data()+i,8);
                        if(g!=w){ std::fprintf(stderr,"iscsi_load[%s]: WR-MISMATCH point=%ld off=%llu i=%zu got=%016llx want=%016llx\n",
                                               c.tag.c_str(),point_idx,(unsigned long long)(off+done),i,
                                               (unsigned long long)g,(unsigned long long)w); break; }
                    }
                }
            }
        }
        S.bytes+=buf.size(); S.wr_bytes+=buf.size(); return 0;
    };
    auto rd=[&](uint64_t off)->int{
        if(ensure()) return -1;
        std::vector<uint8_t> d;
        for(uint64_t done=0; done<buf.size(); done+=256*1024){
            uint64_t chunk=std::min<uint64_t>(256*1024, buf.size()-done);
            uint32_t cnblk=uint32_t(chunk/512);
            std::memset(cdb,0,16);
            cdb[0]=SCSI_OP_READ_10; Ini::cdb_lba(cdb,uint32_t((off+done)/512));
            cdb[7]=uint8_t(cnblk>>8); cdb[8]=uint8_t(cnblk);
            std::vector<uint8_t> part;
            if(ini.scsi(cdb,nullptr,0,part)!=SCSI_ST_GOOD||part.size()!=chunk) return -1;
            d.insert(d.end(),part.begin(),part.end());
        }
        S.bytes+=d.size(); S.rd_bytes+=d.size();
        if(c.verify && !check_matrix(d,off,s)){
            S.mismatches++;
            if(S.mismatches<=3){
                for(size_t i=0;i+8<=d.size();i+=8){
                    uint64_t g,w; std::memcpy(&g,d.data()+i,8);
                    w=((uint64_t(s)+((off+i)/65536)%32)<<40)^((((off+i)/512)+((off+i)/65536)%32)<<16)^((off+i)/8);
                    if(g!=w){ std::fprintf(stderr,"iscsi_load[%s]: RD-MISMATCH point=%ld off=%llu i=%zu got=%016llx want=%016llx\n",
                                           c.tag.c_str(),point_idx,(unsigned long long)off,i,
                                           (unsigned long long)g,(unsigned long long)w); break; }
                }
            }
            return -2;
        }
        return 0;
    };
    auto sync=[&]()->int{
        if(ensure()) return -1;
        std::memset(cdb,0,16);
        cdb[0]=SCSI_OP_SYNCHRONIZE_CACHE;
        return (int)ini.scsi(cdb,nullptr,0,r);
    };

    if(c.profile=="seq"||c.profile=="backup"){
        const uint64_t ab=base*512; // absolute window base — seq/append/backup used relative
                                    // offsets and stomped LBA [0,range) incl. SQUFS01 metadata
        for(uint64_t off=0; off+ c.block<=range+1 && off<range; off+=c.block){
            if(wr(ab+off)){ S.errors++; break; }
            S.ops++;
            if(c.profile=="backup" && off>0 && ((off/c.block)&1)==0){ // every 2nd block: read 1:3 mix
                uint64_t roff=((off/c.block)/2)*c.block;
                if(rd(ab+roff)==-1) S.errors++;
                S.ops++;
            }
        }
        if(c.profile=="seq"){
            for(uint64_t off=0; off<range; off+=c.block){
                if(rd(ab+off)==-1) S.errors++;
                S.ops++;
            }
        }
        sync();
    } else if(c.profile=="append"){
        const uint64_t ab=base*512;
        for(uint64_t off=0; off<range; off+=c.block){
            if(wr(ab+off)){ S.errors++; break; }
            S.ops++;
        }
        sync();
    } else if(c.profile=="rand"){
        uint64_t slots=range/c.block;
        std::vector<uint64_t> widx; // written slots (rand reads only from written set)
        uint64_t x=0x9e3779b97f4a7c15ull ^ (uint64_t(s)<<32) ^ uint64_t(point_idx);
        for(uint64_t i=0;i<slots;i++){
            x^=x<<13; x^=x>>7; x^=x<<17;
            uint64_t off=base*512+((x%slots)*c.block);
            if(((x>>32)&0xff)<178 || widx.empty()){ if(wr(off)) S.errors++; else widx.push_back(x%slots); }
            else { if(rd(base*512+(widx[x % widx.size()]*c.block))==-1) S.errors++; }
            S.ops++;
        }
        sync();
    }
    if(ini.logout()) S.errors++;
}

int main(int argc, char** argv){
    signal(SIGPIPE, SIG_IGN);
    Ctx c; c.host="127.0.0.1"; c.port=3260; c.threads=4; c.points=8; c.profile="seq";
    c.window_blocks=32768; c.block=65536; c.seed=0x51; c.verify=false; c.tag="iscsi";
    std::string json_out;
    for(int i=1;i<argc;i++){
        std::string k=argv[i];
        auto next=[&](){ if(i+1>=argc) die("missing value"); return std::string(argv[++i]); };
        if(k=="--host") c.host=next();
        else if(k=="--port") c.port=uint16_t(std::atoi(next().c_str()));
        else if(k=="--threads") c.threads=std::atoi(next().c_str());
        else if(k=="--points") c.points=std::atol(next().c_str());
        else if(k=="--profile") c.profile=next();
        else if(k=="--window-blocks") c.window_blocks=uint32_t(std::strtoul(next().c_str(),nullptr,0));
        else if(k=="--block") c.block=uint32_t(std::strtoul(next().c_str(),nullptr,0));
        else if(k=="--seed") c.seed=uint32_t(std::strtoul(next().c_str(),nullptr,0));
        else if(k=="--plane-offset-blocks") c.plane_offset_blocks=std::strtoull(next().c_str(),nullptr,0);
        else if(k=="--verify") c.verify=true;
        else if(k=="--write-verify") c.write_verify=true;
        else if(k=="--tag") c.tag=next();
        else if(k=="--json") json_out=next();
        else { std::fprintf(stderr,"iscsi_load: unknown arg %s\n",k.c_str()); return 2; }
    }
    if(c.window_blocks==0) die("bad --window-blocks");
    Stats S;
    std::atomic<long> next_point{0};
    auto worker=[&](){
        for(;;){ long p=next_point.fetch_add(1); if(p>=c.points) break; run_point(c,p,S); }
    };
    uint64_t t0=(uint64_t)std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    std::vector<std::thread> tv;
    for(int i=0;i<c.threads;i++) tv.emplace_back(worker);
    for(auto& t:tv) t.join();
    uint64_t dt=(uint64_t)std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count()-t0;
    if(dt==0) dt=1;
    double mbps=double(S.bytes.load())/1048576.0/double(dt);
    std::string summary=std::string("{\"tool\":\"iscsi_load\",\"tag\":\"")+c.tag+"\",\"profile\":\""+c.profile+
        "\",\"points\":"+std::to_string(c.points)+",\"threads\":"+std::to_string(c.threads)+
        ",\"bytes\":"+std::to_string(S.bytes.load())+",\"rd_bytes\":"+std::to_string(S.rd_bytes.load())+
        ",\"wr_bytes\":"+std::to_string(S.wr_bytes.load())+",\"ops\":"+std::to_string(S.ops.load())+
        ",\"errors\":"+std::to_string(S.errors.load())+",\"mismatches\":"+std::to_string(S.mismatches.load())+
        ",\"wr_mismatches\":"+std::to_string(S.wr_mismatches.load())+
        ",\"reconnects\":"+std::to_string(S.reconnects.load())+
        ",\"seconds\":"+std::to_string(dt)+",\"mbps\":"+std::to_string(mbps)+"}";
    std::fprintf(stdout,"%s\n",summary.c_str());
    if(!json_out.empty()){ FILE* f=fopen(json_out.c_str(),"w"); if(f){ fputs(summary.c_str(),f); fputc('\n',f); fclose(f);} }
    return (S.errors.load()||S.mismatches.load()||S.wr_mismatches.load())?1:0;
}
