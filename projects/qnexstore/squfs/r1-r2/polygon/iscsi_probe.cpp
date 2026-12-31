// SPDX-License-Identifier: GPL-3.0
// polygon tool (stage7) — standalone iSCSI smoke probe (mini RFC 3720 initiator).
// Mirrors MiniInitiator of tests/test_iscsi_target.cpp; no squfs deps.
// Serial per-connection: login -> READ CAPACITY(10) -> WRITE10 pattern window
// -> READ10 byte-compare -> SYNCHRONIZE CACHE -> logout, repeated --cycles
// times with rotating LBA/seed. Use iscsiadm+fio for iSCSI bulk load; this
// probe is the byte-exact E2E gate.
//
// Usage: iscsi_probe --host H --port P [--cycles N] [--lba-step N] [--json OUT]
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <signal.h>
#include <unistd.h>
#include <vector>

static void die(const char* m){ std::fprintf(stderr,"iscsi_probe: %s\n",m); std::exit(2); }
static void put_be32(uint8_t* p, uint32_t v){ p[0]=v>>24; p[1]=v>>16; p[2]=v>>8; p[3]=v; }

static int read_full_to(int fd, void* buf, size_t n, int ms){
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

constexpr uint32_t BLK=512;
constexpr uint8_t SCSI_OP_READ_CAPACITY_10=0x25, SCSI_OP_WRITE_10=0x2A,
                  SCSI_OP_READ_10=0x28, SCSI_OP_SYNCHRONIZE_CACHE=0x35,
                  SCSI_OP_SERVICE_ACTION_IN_16=0x9E;
constexpr uint8_t SCSI_ST_GOOD=0;

static void fill_qtafs_pattern(std::vector<uint8_t>& w, uint64_t base_lba, uint32_t nblk, uint64_t s){
    for(uint32_t b=0;b<nblk;b++){
        uint64_t* words=(uint64_t*)(w.data()+(size_t)b*BLK);
        for(size_t k=0;k<BLK/8;k++) words[k]=((s+b)<<40)^((base_lba+b)<<16)^k;
    }
}

struct Ini {
    int fd=-1; uint64_t seq_=0;
    int connect_to(const char* ip, uint16_t port, int ms){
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
        std::vector<uint8_t> dump(al);
        if(al&&read_full_to(fd,dump.data(),al,3000)) return -1;
        std::string rk((const char*)dump.data(),dump.size());
        if(rk.find("AuthMethod=None")==std::string::npos) return -1;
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
        if(write_full_to(fd,bhs,48,5000)) return 0xff;
        if(wlen&&write_full_to(fd,wdata,wlen,15000)) return 0xff;
        uint8_t rbhs[48];
        if(read_full_to(fd,rbhs,48,15000)) return 0xff;
        const uint32_t rl=((uint32_t)rbhs[4]<<16)|((uint32_t)rbhs[5]<<8)|rbhs[6];
        rdata.assign(rl,0);
        if(rl&&read_full_to(fd,rdata.data(),rl,15000)) return 0xff;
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

int main(int argc, char** argv){
    signal(SIGPIPE, SIG_IGN);
    std::string host="127.0.0.1"; uint16_t port=3260; int cycles=5; uint32_t lba_step=37; std::string json_out;
    for(int i=1;i<argc;i++){
        std::string k=argv[i];
        auto next=[&](){ if(i+1>=argc) die("missing value"); return std::string(argv[++i]); };
        if(k=="--host") host=next();
        else if(k=="--port") port=uint16_t(std::atoi(next().c_str()));
        else if(k=="--cycles") cycles=std::atoi(next().c_str());
        else if(k=="--lba-step") lba_step=uint32_t(std::strtoul(next().c_str(),nullptr,0));
        else if(k=="--json") json_out=next();
        else { std::fprintf(stderr,"iscsi_probe: unknown arg %s\n",k.c_str()); return 2; }
    }
    Ini ini;
    if(ini.connect_to(host.c_str(),port,3000)){ std::fprintf(stderr,"iscsi_probe: connect %s:%u failed\n",host.c_str(),port); return 1; }
    if(ini.login()) die("login");
    uint8_t cdb[16]={0};
    cdb[0]=SCSI_OP_READ_CAPACITY_10;
    std::vector<uint8_t> r;
    if(ini.scsi(cdb,nullptr,0,r)!=SCSI_ST_GOOD||r.size()!=8) die("read_capacity");
    uint32_t last=((uint32_t)r[0]<<24)|((uint32_t)r[1]<<16)|((uint32_t)r[2]<<8)|r[3];
    const uint32_t blksz=((uint32_t)r[4]<<24)|((uint32_t)r[5]<<16)|((uint32_t)r[6]<<8)|r[7];
    if(blksz!=BLK) die("block size != 512");
    uint64_t total_blocks;
    if(last==0xFFFFFFFFu){
        std::memset(cdb,0,16);
        cdb[0]=SCSI_OP_SERVICE_ACTION_IN_16; cdb[1]=0x10; cdb[13]=32;
        std::vector<uint8_t> r16;
        if(ini.scsi(cdb,nullptr,0,r16)!=SCSI_ST_GOOD||r16.size()<12) die("read_capacity16");
        uint64_t last16=0;
        for(int i=0;i<8;i++) last16=(last16<<8)|r16[i];
        total_blocks=last16+1;
    } else total_blocks=uint64_t(last)+1;
    if(total_blocks<64) die("LUN too small");

    uint64_t bytes=0; int errors=0, mismatches=0;
    auto t0=std::chrono::steady_clock::now();
    for(int it=0; it<cycles; ++it){
        const uint32_t nblk=8;
        const uint64_t lba=1280+((uint64_t)it*lba_step)%((total_blocks>1344)?total_blocks-1344:1); // guard SQUFS01 metadata
        const uint64_t seed=it+1;
        std::vector<uint8_t> w(nblk*BLK), rd;
        fill_qtafs_pattern(w,lba,nblk,seed);
        std::memset(cdb,0,16);
        cdb[0]=SCSI_OP_WRITE_10; Ini::cdb_lba(cdb,(uint32_t)lba); cdb[7]=nblk>>8; cdb[8]=nblk;
        if(ini.scsi(cdb,w.data(),w.size(),r)!=SCSI_ST_GOOD){ errors++; continue; }
        std::memset(cdb,0,16);
        cdb[0]=SCSI_OP_READ_10; Ini::cdb_lba(cdb,(uint32_t)lba); cdb[7]=nblk>>8; cdb[8]=nblk;
        if(ini.scsi(cdb,nullptr,0,rd)!=SCSI_ST_GOOD||rd.size()!=w.size()){ errors++; continue; }
        if(std::memcmp(rd.data(),w.data(),w.size())) mismatches++;
        std::memset(cdb,0,16);
        cdb[0]=SCSI_OP_SYNCHRONIZE_CACHE;
        if(ini.scsi(cdb,nullptr,0,r)!=SCSI_ST_GOOD){ errors++; continue; }
        bytes+=w.size();
    }
    double dt=std::chrono::duration<double>(std::chrono::steady_clock::now()-t0).count();
    if(ini.logout()) errors++;
    std::string summary=std::string("{\"tool\":\"iscsi_probe\",\"host\":\"")+host+"\",\"port\":"+std::to_string(port)+
        ",\"blocks\":"+std::to_string(total_blocks)+",\"cycles\":"+std::to_string(cycles)+
        ",\"bytes\":"+std::to_string(bytes)+",\"errors\":"+std::to_string(errors)+
        ",\"mismatches\":"+std::to_string(mismatches)+",\"seconds\":"+std::to_string(dt)+"}";
    std::fprintf(stdout,"%s\n",summary.c_str());
    if(!json_out.empty()){ FILE* f=fopen(json_out.c_str(),"w"); if(f){ fputs(summary.c_str(),f); fputc('\n',f); fclose(f);} }
    return (errors||mismatches)?1:0;
}
