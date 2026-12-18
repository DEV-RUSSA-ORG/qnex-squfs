// SPDX-License-Identifier: GPL-3.0
// polygon tool (stage7) — standalone SMB2.1 load generator / smoke client.
// Mirrors the hand-rolled SMB2 client of tests/test_smbd.cpp; no squfs deps.
// CLI and profile semantics identical to nfs_load (see its header).
//
// Usage: smb_load --host H --port P [--share NAME] --threads N --points M ...
//                 --profile seq|append|rand|backup --block BYTES --range BYTES \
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

static void die(const char* m){ std::fprintf(stderr,"smb_load: %s\n",m); std::exit(2); }
static uint16_t g16(const uint8_t* p){ return uint16_t((p[0]<<8)|p[1]); }
static uint32_t g32(const uint8_t* p){ return (uint32_t(p[0])<<24)|(uint32_t(p[1])<<16)|(uint32_t(p[2])<<8)|p[3]; }
static uint64_t g64(const uint8_t* p){ return (uint64_t(g32(p))<<32)|g32(p+4); }

struct W {
    std::vector<uint8_t> b;
    void u8(uint8_t v){ b.push_back(v); }
    void be16(uint16_t v){ b.push_back(uint8_t(v>>8)); b.push_back(uint8_t(v)); }
    void be32(uint32_t v){ be16(uint16_t(v>>16)); be16(uint16_t(v)); }
    void be64(uint64_t v){ be32(uint32_t(v>>32)); be32(uint32_t(v)); }
    void le16(uint16_t v){ b.push_back(uint8_t(v)); b.push_back(uint8_t(v>>8)); }
    void le32(uint32_t v){ le16(uint16_t(v)); le16(uint16_t(v>>16)); }
    void bytes(const uint8_t* d,size_t l){ b.insert(b.end(),d,d+l); }
    void zeros(size_t n){ b.insert(b.end(),n,0); }
};
static std::string u16le(const std::string& s){
    std::string o; o.reserve(s.size()*2);
    for(char ch: s){ o.push_back(ch); o.push_back(0); }
    return o;
}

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

constexpr uint32_t ST_SUCCESS=0, ST_MORE_PROCESSING_REQUIRED=0xC0000016;

struct Smb2Client {
    static constexpr size_t HDR=64;
    int fd; uint64_t msgid=0; uint64_t session=0; uint32_t tree=0; uint16_t dialect=0;
    std::string host;
    explicit Smb2Client(int f, std::string h):fd(f),host(std::move(h)){}

    uint32_t xchg(uint16_t cmd, const std::vector<uint8_t>& body, std::vector<uint8_t>* payload, bool new_session=false){
        W w;
        const uint8_t proto[4]={0xFE,'S','M','B'};
        w.bytes(proto,4);
        w.be16(HDR); w.be16(0); w.be32(0); w.be16(cmd);
        w.be16(1); w.be32(0); w.be32(0);
        w.be64(++msgid);
        w.be32(0); w.be32(tree);
        w.be64(new_session?0:session);
        w.zeros(16);
        w.bytes(body.data(),body.size());
        uint8_t nb[4]={0x00,uint8_t(w.b.size()>>16),uint8_t(w.b.size()>>8),uint8_t(w.b.size())};
        if(write_full(fd,nb,4)||write_full(fd,w.b.data(),w.b.size())) die("smb write");
        uint8_t rnb[4];
        if(read_full(fd,rnb,4)||rnb[0]!=0x00) die("smb read nb");
        uint32_t mlen=(uint32_t(rnb[1])<<16)|(uint32_t(rnb[2])<<8)|uint32_t(rnb[3]);
        if(mlen<HDR||mlen>8*1024*1024) die("smb reply len");
        std::vector<uint8_t> msg(mlen);
        if(read_full(fd,msg.data(),mlen)) die("smb read msg");
        if(std::memcmp(msg.data(),"\xfeSMB",4)!=0||g16(msg.data()+12)!=cmd||g64(msg.data()+24)!=msgid) die("smb reply hdr");
        uint32_t status=g32(msg.data()+8);
        session=g64(msg.data()+40);
        tree=g32(msg.data()+36);
        payload->assign(msg.begin()+HDR,msg.end());
        return status;
    }
    uint32_t negotiate(){
        W b;
        b.be16(36); b.be16(1); b.be16(1); b.be16(0); b.be32(0);
        for(int i=0;i<16;i++) b.u8(uint8_t(i*7+1));
        b.be64(0); b.be16(0x0210);
        std::vector<uint8_t> p;
        uint32_t st=xchg(0x0000,b.b,&p,true);
        if(st!=ST_SUCCESS) die("negotiate");
        dialect=g16(p.data()+4);
        if(dialect!=0x0210) die("dialect");
        return st;
    }
    uint32_t session_setup_anon(){
        W ntlm;
        ntlm.bytes(reinterpret_cast<const uint8_t*>("NTLMSSP\0"),8);
        ntlm.be32(1);
        ntlm.be32(0x00000800|0x00000001|0x00000004);
        W b1;
        b1.be16(25); b1.u8(0); b1.u8(1); b1.be32(0); b1.be32(0);
        b1.be16(HDR+24); b1.be16(uint16_t(ntlm.b.size())); b1.be64(0);
        b1.bytes(ntlm.b.data(),ntlm.b.size());
        std::vector<uint8_t> p;
        uint32_t st=xchg(0x0001,b1.b,&p,true);
        if(st!=ST_MORE_PROCESSING_REQUIRED) die("session challenge");
        W auth;
        auth.bytes(reinterpret_cast<const uint8_t*>("NTLMSSP\0"),8);
        auth.be32(3);
        for(int i=0;i<6;i++){ auth.be16(0); auth.be16(0); auth.be32(0); }
        auth.be32(0x00000800);
        W b2;
        b2.be16(25); b2.u8(0); b2.u8(1); b2.be32(0); b2.be32(0);
        b2.be16(HDR+24); b2.be16(uint16_t(auth.b.size())); b2.be64(session);
        b2.bytes(auth.b.data(),auth.b.size());
        st=xchg(0x0001,b2.b,&p);
        if(st!=ST_SUCCESS) die("session auth");
        return st;
    }
    uint32_t tree_connect(const std::string& share){
        std::string path=u16le("\\\\"+host+"\\"+share);
        W b;
        b.be16(9); b.be16(0); b.be16(HDR+8); b.be16(uint16_t(path.size()));
        b.bytes(reinterpret_cast<const uint8_t*>(path.data()),path.size());
        std::vector<uint8_t> p;
        return xchg(0x0003,b.b,&p);
    }
    struct CreateRes{ uint32_t action; uint64_t eof; uint32_t attrs; uint8_t fid[16]; };
    uint32_t create(const std::string& name, uint32_t access, uint32_t dispo, uint32_t options, CreateRes* cr){
        std::string nm=u16le(name);
        W b;
        b.be16(57); b.u8(0); b.u8(0); b.be32(2); b.be64(0); b.be64(0);
        b.be32(access); b.be32(0); b.be32(3);
        b.be32(dispo); b.be32(options);
        b.be16(HDR+56); b.be16(uint16_t(nm.size()));
        b.be32(0); b.be32(0);
        b.bytes(reinterpret_cast<const uint8_t*>(nm.data()),nm.size());
        std::vector<uint8_t> p;
        uint32_t st=xchg(0x0005,b.b,&p);
        if(st==ST_SUCCESS){
            cr->action=g32(p.data()+4);
            cr->eof=g64(p.data()+48);
            cr->attrs=g32(p.data()+56);
            std::memcpy(cr->fid,p.data()+64,16);
        }
        return st;
    }
    uint32_t read(const uint8_t fid[16], uint64_t off, size_t len, std::vector<uint8_t>* data){
        W b;
        b.be16(49); b.u8(0); b.u8(0); b.be32(uint32_t(len)); b.be64(off);
        b.bytes(fid,16); b.be32(0); b.be32(0); b.be32(0); b.be16(0); b.be16(0);
        std::vector<uint8_t> p;
        uint32_t st=xchg(0x0008,b.b,&p);
        if(st==ST_SUCCESS){ uint32_t dl=g32(p.data()+4); data->assign(p.begin()+16,p.begin()+16+dl); }
        return st;
    }
    uint32_t write(const uint8_t fid[16], uint64_t off, const std::vector<uint8_t>& data, uint32_t* written){
        W b;
        b.be16(49); b.be16(HDR+48); b.be32(uint32_t(data.size())); b.be64(off);
        b.bytes(fid,16); b.be32(0); b.be32(0); b.be16(0); b.be16(0); b.be32(0);
        b.bytes(data.data(),data.size());
        std::vector<uint8_t> p;
        uint32_t st=xchg(0x0009,b.b,&p);
        if(st==ST_SUCCESS) *written=g32(p.data()+4);
        return st;
    }
    uint32_t close(const uint8_t fid[16]){
        W b;
        b.be16(24); b.be16(0); b.be32(0);
        b.bytes(fid,16);
        std::vector<uint8_t> p;
        return xchg(0x0006,b.b,&p);
    }
};

struct Ctx {
    std::string host, share, export_dir, profile, tag;
    uint16_t port; int threads; long points;
    uint32_t block; uint64_t range; uint32_t seed; bool verify;
};
struct Stats {
    std::atomic<uint64_t> bytes{0}, ops{0}, errors{0}, mismatches{0}, rd_bytes{0}, wr_bytes{0};
};
static uint64_t now_us(){
    using namespace std::chrono;
    return duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count();
}
static uint64_t now_s(){
    using namespace std::chrono;
    return duration_cast<seconds>(steady_clock::now().time_since_epoch()).count();
}

static void run_point(const Ctx& c, long point_idx, Stats& S){
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
    if(fd<0) die("socket");
    sockaddr_in sa{}; sa.sin_family=AF_INET; sa.sin_port=htons(c.port);
    if(inet_pton(AF_INET,c.host.c_str(),&sa.sin_addr)!=1) die("bad --host");
    if(connect(fd,(sockaddr*)&sa,sizeof(sa))){ std::fprintf(stderr,"smb_load: connect %s:%u failed\n",c.host.c_str(),c.port); std::exit(1);} 
    Smb2Client cl(fd,c.host);
    cl.negotiate(); cl.session_setup_anon();
    if(cl.tree_connect(c.share)!=ST_SUCCESS) die("tree_connect");
    std::string name="sess-"+c.tag+"-"+std::to_string(point_idx)+".dat";
    Smb2Client::CreateRes cr{};
    constexpr uint32_t GENERIC_ALL_=0x10000000u;
    uint32_t cst=cl.create(name,GENERIC_ALL_,0x00000002/*FILE_CREATE*/,0x00000040/*NON_DIR*/,&cr);
    if(cst==0xC0000035u){ // NAME_COLLISION: server-side OPEN_IF/OPEN of existing returns NOT_FOUND
        cst=cl.create(name,GENERIC_ALL_,0x00000000/*FILE_OPEN*/,0x00000040,&cr); // verify open works at all
        if(cst==0xC0000034u){ // existing file not openable by this server: unique name per run
            name+="."+std::to_string(uint64_t(getpid())*1000000ull+uint64_t(now_us()%1000000));
            cst=cl.create(name,GENERIC_ALL_,0x00000002,0x00000040,&cr);
        }
    }
    if(cst!=ST_SUCCESS){ std::fprintf(stderr,"smb_load: create st=0x%08x name=%s\n",cst,name.c_str()); std::exit(2); }
    uint32_t s=c.seed+uint32_t(point_idx)*2654435761u;
    std::vector<uint8_t> buf(c.block);
    uint64_t done=0;
    if(c.profile=="seq"||c.profile=="backup"){
        for(uint64_t off=0; off<c.range; off+=c.block){
            fill_matrix(buf,off,s);
            uint32_t wr=0;
            if(cl.write(cr.fid,off,buf,&wr)!=ST_SUCCESS||wr!=c.block){ S.errors++; break; }
            S.bytes+=buf.size(); S.wr_bytes+=buf.size(); S.ops++;
            if(c.profile=="backup" && off>0 && ((off/c.block)&7)==0){
                uint64_t roff=((off/c.block)/2)*c.block;
                std::vector<uint8_t> rd;
                if(cl.read(cr.fid,roff,c.block,&rd)!=ST_SUCCESS||rd.size()!=c.block) S.errors++;
                else { S.rd_bytes+=rd.size(); if(c.verify && !check_matrix(rd,roff,s)) S.mismatches++; }
            }
            done=off+c.block;
        }
        if(c.profile=="seq"){
            for(uint64_t off=0; off<done; off+=c.block){
                std::vector<uint8_t> rd;
                if(cl.read(cr.fid,off,c.block,&rd)!=ST_SUCCESS||rd.size()!=c.block){ S.errors++; continue; }
                S.rd_bytes+=rd.size();
                if(c.verify && !check_matrix(rd,off,s)) S.mismatches++;
                S.ops++;
            }
        }
    } else if(c.profile=="append"){
        for(uint64_t off=0; off<c.range; off+=c.block){
            fill_matrix(buf,off,s);
            uint32_t wr=0;
            if(cl.write(cr.fid,off,buf,&wr)!=ST_SUCCESS||wr!=c.block){ S.errors++; break; }
            S.bytes+=buf.size(); S.wr_bytes+=buf.size(); S.ops++;
        }
    } else if(c.profile=="rand"){
        uint64_t n=c.range/c.block;
        std::vector<uint64_t> widx; // written block indices (rand reads only from written set)
        uint64_t x=0x9e3779b97f4a7c15ull ^ (uint64_t(s)<<32) ^ uint64_t(point_idx);
        for(uint64_t i=0;i<n;i++){
            x^=x<<13; x^=x>>7; x^=x<<17;
            uint64_t off=(x%n)*c.block;
            if(((x>>32)&0xff)<178 || widx.empty()){
                fill_matrix(buf,off,s);
                uint32_t wr=0;
                if(cl.write(cr.fid,off,buf,&wr)!=ST_SUCCESS||wr!=c.block){ S.errors++; continue; }
                widx.push_back((x%n));
                S.bytes+=buf.size(); S.wr_bytes+=buf.size();
            } else {
                off=widx[x % widx.size()]*c.block; // read only a written block
                std::vector<uint8_t> rd;
                if(cl.read(cr.fid,off,c.block,&rd)!=ST_SUCCESS){ S.errors++; continue; }
                S.bytes+=rd.size(); S.rd_bytes+=rd.size();
                if(c.verify && rd.size()==c.block && !check_matrix(rd,off,s)) S.mismatches++;
            }
            S.ops++;
        }
    }
    cl.close(cr.fid);
    close(fd);
}

int main(int argc, char** argv){
    Ctx c; c.host="127.0.0.1"; c.share="squfs"; c.port=445; c.threads=4; c.points=8;
    c.profile="seq"; c.block=1024*1024; c.range=64ull*1024*1024; c.seed=0x51; c.verify=false; c.tag="smb";
    std::string json_out;
    for(int i=1;i<argc;i++){
        std::string k=argv[i];
        auto next=[&](){ if(i+1>=argc) die("missing value"); return std::string(argv[++i]); };
        if(k=="--host") c.host=next();
        else if(k=="--port") c.port=uint16_t(std::atoi(next().c_str()));
        else if(k=="--share") c.share=next();
        else if(k=="--threads") c.threads=std::atoi(next().c_str());
        else if(k=="--points") c.points=std::atol(next().c_str());
        else if(k=="--profile") c.profile=next();
        else if(k=="--block") c.block=uint32_t(std::strtoul(next().c_str(),nullptr,0));
        else if(k=="--range") c.range=std::strtoull(next().c_str(),nullptr,0);
        else if(k=="--seed") c.seed=uint32_t(std::strtoul(next().c_str(),nullptr,0));
        else if(k=="--verify") c.verify=true;
        else if(k=="--tag") c.tag=next();
        else if(k=="--json") json_out=next();
        else { std::fprintf(stderr,"smb_load: unknown arg %s\n",k.c_str()); return 2; }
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
    std::string summary=std::string("{\"tool\":\"smb_load\",\"tag\":\"")+c.tag+"\",\"profile\":\""+c.profile+
        "\",\"points\":"+std::to_string(c.points)+",\"threads\":"+std::to_string(c.threads)+
        ",\"bytes\":"+std::to_string(S.bytes.load())+",\"rd_bytes\":"+std::to_string(S.rd_bytes.load())+
        ",\"wr_bytes\":"+std::to_string(S.wr_bytes.load())+",\"ops\":"+std::to_string(S.ops.load())+
        ",\"errors\":"+std::to_string(S.errors.load())+",\"mismatches\":"+std::to_string(S.mismatches.load())+
        ",\"seconds\":"+std::to_string(dt)+",\"mbps\":"+std::to_string(mbps)+"}";
    std::fprintf(stdout,"%s\n",summary.c_str());
    if(!json_out.empty()){ FILE* f=fopen(json_out.c_str(),"w"); if(f){ fputs(summary.c_str(),f); fputc('\n',f); fclose(f);} }
    return (S.errors.load()||S.mismatches.load())?1:0;
}
