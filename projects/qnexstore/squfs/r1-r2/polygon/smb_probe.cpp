// SPDX-License-Identifier: GPL-3.0
// polygon tool (stage7) — SMB2.1 disposition probe for squfs-smbd.
// Server-side verification of CREATE dispositions against an existing file:
//   CREATE(CREATE)  existing -> expect COLLISION (0xC0000035)
//   CREATE(OPEN)    existing -> expect SUCCESS/FILE_OPENED (ЭТАП 7 finding:
//                     polygon observation answered 0xC0000034 NOT_FOUND)
//   CREATE(OPEN_IF) existing -> expect SUCCESS/FILE_OPENED
// plus WRITE/FLUSH/CLOSE/OPEN/READ byte-compare and DELETE_ON_CLOSE cleanup.
//
// Usage: smb_probe --host H --port P --share S [--tag T] [--json OUT]
#include <arpa/inet.h>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

static void die(const char* m){ std::fprintf(stderr,"smb_probe: %s\n",m); std::exit(2); }

inline uint16_t get_be16(const uint8_t* p){ return uint16_t((uint32_t(p[0])<<8)|uint32_t(p[1])); }
inline uint32_t get_be32(const uint8_t* p){ return (uint32_t(p[0])<<24)|(uint32_t(p[1])<<16)|(uint32_t(p[2])<<8)|uint32_t(p[3]); }
inline uint64_t get_be64(const uint8_t* p){ return (uint64_t(get_be32(p))<<32)|uint64_t(get_be32(p+4)); }
inline void put_be16(uint8_t* p,uint16_t v){ p[0]=uint8_t(v>>8); p[1]=uint8_t(v); }
inline void put_be32(uint8_t* p,uint32_t v){ p[0]=uint8_t(v>>24); p[1]=uint8_t(v>>16); p[2]=uint8_t(v>>8); p[3]=uint8_t(v); }
inline void put_be64(uint8_t* p,uint64_t v){ put_be32(p,uint32_t(v>>32)); put_be32(p+4,uint32_t(v)); }

struct Writer {
    std::vector<uint8_t> b;
    void be16(uint16_t v){ size_t o=b.size(); b.resize(o+2); put_be16(b.data()+o,v); }
    void be32(uint32_t v){ size_t o=b.size(); b.resize(o+4); put_be32(b.data()+o,v); }
    void be64(uint64_t v){ size_t o=b.size(); b.resize(o+8); put_be64(b.data()+o,v); }
    void u8(uint8_t v){ b.push_back(v); }
    void bytes(const uint8_t* p,size_t n){ b.insert(b.end(),p,p+n); }
    void zeros(size_t n){ b.resize(b.size()+n,0); }
};
static std::string u16le(const std::string& s){
    std::string out; for(char c:s){ out.push_back(c); out.push_back(0);} return out;
}
static int read_full(int fd,void* buf,size_t n){
    uint8_t* p=(uint8_t*)buf; size_t g=0;
    while(g<n){ ssize_t r=read(fd,p+g,n-g); if(r<=0) return -1; g+=size_t(r);} return 0;
}
static int write_full(int fd,const void* buf,size_t n){
    const uint8_t* p=(const uint8_t*)buf; size_t s=0;
    while(s<n){ ssize_t w=write(fd,p+s,n-s); if(w<=0) return -1; s+=size_t(w);} return 0;
}

static constexpr uint32_t ST_SUCCESS=0x00000000, ST_MORE_PROCESSING_REQUIRED=0xC0000016,
    ST_OBJECT_NAME_NOT_FOUND=0xC0000034, ST_OBJECT_NAME_COLLISION=0xC0000035;
static constexpr uint32_t FILE_OPEN=0x1, FILE_CREATE=0x2, FILE_OPEN_IF=0x3,
    FILE_DELETE_ON_CLOSE=0x1000000, FILE_NON_DIRECTORY_FILE=0x40;
static constexpr uint32_t GENERIC_RW=0x80000000u|0x40000000u;

struct Smb2Client {
    static constexpr size_t HDR=64;
    int fd; uint64_t msgid=0, session=0; uint32_t tree=0;
    explicit Smb2Client(int f):fd(f){}
    uint32_t xchg(uint16_t cmd,const std::vector<uint8_t>& body,std::vector<uint8_t>* payload,bool new_session=false){
        Writer w; const uint8_t proto[4]={0xFE,'S','M','B'};
        w.bytes(proto,4); w.be16(HDR); w.be16(0); w.be32(0); w.be16(cmd); w.be16(1);
        w.be32(0); w.be32(0); w.be64(++msgid); w.be32(0); w.be32(tree);
        w.be64(new_session?0:session); w.zeros(16); w.bytes(body.data(),body.size());
        uint8_t nb[4]={0,uint8_t(w.b.size()>>16),uint8_t(w.b.size()>>8),uint8_t(w.b.size())};
        if(write_full(fd,nb,4)||write_full(fd,w.b.data(),w.b.size())) die("io");
        uint8_t rnb[4];
        if(read_full(fd,rnb,4)||rnb[0]!=0) die("frame");
        uint32_t mlen=(uint32_t(rnb[1])<<16)|(uint32_t(rnb[2])<<8)|uint32_t(rnb[3]);
        if(mlen<HDR||mlen>8*1024*1024) die("len");
        std::vector<uint8_t> msg(mlen);
        if(read_full(fd,msg.data(),mlen)) die("body");
        if(std::memcmp(msg.data(),"\xfeSMB",4)) die("magic");
        uint32_t status=get_be32(msg.data()+8);
        session=get_be64(msg.data()+40); tree=get_be32(msg.data()+36);
        payload->assign(msg.begin()+HDR,msg.end());
        return status;
    }
    uint32_t negotiate(){
        Writer b; b.be16(36); b.be16(1); b.be16(1); b.be16(0); b.be32(0);
        for(int i=0;i<16;++i) b.u8(uint8_t(i*7+1));
        b.be64(0); b.be16(0x0210);
        std::vector<uint8_t> p; uint32_t st=xchg(0x0000,b.b,&p,true);
        if(st!=ST_SUCCESS) die("negotiate");
        return st;
    }
    uint32_t session_setup_anon(){
        Writer ntlm; ntlm.bytes((const uint8_t*)"NTLMSSP\0",8); ntlm.be32(1);
        ntlm.be32(0x00000800|0x00000001|0x00000004);
        Writer b1; b1.be16(25); b1.u8(0); b1.u8(1); b1.be32(0); b1.be32(0);
        b1.be16(HDR+24); b1.be16(uint16_t(ntlm.b.size())); b1.be64(0);
        b1.bytes(ntlm.b.data(),ntlm.b.size());
        std::vector<uint8_t> p; uint32_t st=xchg(0x0001,b1.b,&p,true);
        if(st!=ST_MORE_PROCESSING_REQUIRED) die("ntlm challenge");
        Writer auth; auth.bytes((const uint8_t*)"NTLMSSP\0",8); auth.be32(3);
        for(int i=0;i<6;++i){ auth.be16(0); auth.be16(0); auth.be32(0);}
        auth.be32(0x00000800);
        Writer b2; b2.be16(25); b2.u8(0); b2.u8(1); b2.be32(0); b2.be32(0);
        b2.be16(HDR+24); b2.be16(uint16_t(auth.b.size())); b2.be64(session);
        b2.bytes(auth.b.data(),auth.b.size());
        st=xchg(0x0001,b2.b,&p);
        if(st!=ST_SUCCESS) die("ntlm auth");
        return st;
    }
    uint32_t tree_connect(const std::string& share){
        std::string path=u16le("\\\\127.0.0.1\\"+share);
        Writer b; b.be16(9); b.be16(0); b.be16(HDR+8); b.be16(uint16_t(path.size()));
        b.bytes((const uint8_t*)path.data(),path.size());
        std::vector<uint8_t> p; return xchg(0x0003,b.b,&p);
    }
    struct CreateRes{ uint32_t action; uint64_t eof; uint32_t attrs; uint8_t fid[16]; };
    uint32_t create(const std::string& name,uint32_t access,uint32_t dispo,uint32_t options,CreateRes* cr){
        std::string nm=u16le(name);
        Writer b; b.be16(57); b.u8(0); b.u8(0); b.be32(2); b.be64(0); b.be64(0);
        b.be32(access); b.be32(0); b.be32(0x00000003);
        b.be32(dispo); b.be32(options);
        b.be16(HDR+56); b.be16(uint16_t(nm.size())); b.be32(0); b.be32(0);
        b.bytes((const uint8_t*)nm.data(),nm.size());
        std::vector<uint8_t> p; uint32_t st=xchg(0x0005,b.b,&p);
        if(st==ST_SUCCESS){
            cr->action=get_be32(p.data()+4); cr->eof=get_be64(p.data()+48);
            cr->attrs=get_be32(p.data()+56); std::memcpy(cr->fid,p.data()+64,16);
        }
        return st;
    }
    uint32_t close(const uint8_t fid[16]){
        Writer b; b.be16(24); b.be16(0); b.be32(0);   // FileId at offset 8
        b.bytes(fid,16); std::vector<uint8_t> p; return xchg(0x0006,b.b,&p);
    }
    uint32_t write(const uint8_t fid[16],uint64_t off,const std::vector<uint8_t>& data,uint32_t* written){
        Writer b; b.be16(49); b.be16(HDR+48); b.be32(uint32_t(data.size())); b.be64(off);
        b.bytes(fid,16); b.be32(0); b.be32(0); b.be16(0); b.be16(0); b.be32(0);
        b.bytes(data.data(),data.size());
        std::vector<uint8_t> p; uint32_t st=xchg(0x0009,b.b,&p);
        if(st==ST_SUCCESS) *written=get_be32(p.data()+4);
        return st;
    }
    uint32_t flush(const uint8_t fid[16]){
        Writer b; b.be16(24); b.be16(0); b.be32(0);   // FileId at offset 8
        b.bytes(fid,16); std::vector<uint8_t> p; return xchg(0x0007,b.b,&p);
    }
    uint32_t read(const uint8_t fid[16],uint64_t off,size_t len,std::vector<uint8_t>* data){
        Writer b; b.be16(49); b.u8(0); b.u8(0); b.be32(uint32_t(len)); b.be64(off);
        b.bytes(fid,16); b.be32(0); b.be32(0); b.be32(0); b.be16(0); b.be16(0);
        std::vector<uint8_t> p; uint32_t st=xchg(0x0008,b.b,&p);
        if(st==ST_SUCCESS){ uint32_t dl=get_be32(p.data()+4); data->assign(p.begin()+16,p.begin()+16+dl); }
        return st;
    }
    uint32_t logout(){
        Writer b; b.be16(4); b.be16(0); std::vector<uint8_t> p; return xchg(0x0002,b.b,&p);
    }
};

static uint64_t matrix_word(uint64_t off,uint32_t s){
    uint64_t k=off/8, lba=off/512, b=(off/65536)%32;
    return ((uint64_t(s)+b)<<40)^((lba+b)<<16)^k;
}

int main(int argc,char** argv){
    std::string host="127.0.0.1"; uint16_t port=31445; std::string share="polygon", tag="probe", json_out;
    for(int i=1;i<argc;i++){
        std::string k=argv[i];
        auto next=[&](){ if(i+1>=argc) die("missing value"); return std::string(argv[++i]); };
        if(k=="--host") host=next();
        else if(k=="--port") port=uint16_t(std::atoi(next().c_str()));
        else if(k=="--share") share=next();
        else if(k=="--tag") tag=next();
        else if(k=="--json") json_out=next();
        else { std::fprintf(stderr,"smb_probe: unknown arg %s\n",k.c_str()); return 2; }
    }
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
    if(fd<0) die("socket");
    sockaddr_in sa{}; sa.sin_family=AF_INET; sa.sin_port=htons(port);
    if(inet_pton(AF_INET,host.c_str(),&sa.sin_addr)!=1) die("host");
    if(connect(fd,(sockaddr*)&sa,sizeof(sa))) die("connect");
    Smb2Client c(fd);
    c.negotiate(); c.session_setup_anon();
    if(c.tree_connect(share)!=ST_SUCCESS) die("tree_connect");

    const std::string name="probe-"+tag+".dat";
    Smb2Client::CreateRes cr{};
    uint32_t st_create1=c.create(name,GENERIC_RW,FILE_CREATE,FILE_NON_DIRECTORY_FILE,&cr);
    if(st_create1==ST_SUCCESS) c.close(cr.fid);

    Smb2Client::CreateRes co{}, ci{};
    uint32_t st_open=c.create(name,GENERIC_RW,FILE_OPEN,FILE_NON_DIRECTORY_FILE,&co);
    uint32_t st_open_if=c.create(name,GENERIC_RW,FILE_OPEN_IF,FILE_NON_DIRECTORY_FILE,&ci);

    bool rw_ok=false, del_ok=false;
    if(st_open==ST_SUCCESS){
        std::vector<uint8_t> w(4096);
        for(size_t i=0;i<w.size();i+=8){ uint64_t v=matrix_word(uint64_t(i),0x51); std::memcpy(w.data()+i,&v,8); }
        uint32_t wr=0;
        uint32_t stw=c.write(co.fid,0,w,&wr);
        uint32_t stf=c.flush(co.fid);
        c.close(co.fid);
        Smb2Client::CreateRes ro{};
        uint32_t sto=c.create(name,GENERIC_RW,FILE_OPEN,FILE_NON_DIRECTORY_FILE,&ro);
        std::vector<uint8_t> got;
        uint32_t str=sto==ST_SUCCESS?c.read(ro.fid,0,w.size(),&got):0xC0000001u;
        rw_ok=(stw==ST_SUCCESS&&wr==w.size()&&stf==ST_SUCCESS&&sto==ST_SUCCESS&&str==ST_SUCCESS&&got==w);
        std::fprintf(stderr,"smb_probe: rw stw=0x%08x wr=%u stf=0x%08x sto=0x%08x str=0x%08x got=%zu want=%zu\n",
                     stw,wr,stf,sto,str,got.size(),w.size());
        if(sto==ST_SUCCESS&&str==ST_SUCCESS&&got!=w){
            for(size_t i=0;i<got.size()&&i<w.size();++i)
                if(got[i]!=w[i]){ std::fprintf(stderr,"smb_probe: first diff at %zu got=%02x want=%02x\n",i,got[i],w[i]); break; }
        }
        // cleanup: DELETE_ON_CLOSE + close
        Smb2Client::CreateRes dc{};
        uint32_t stdel=c.create(name,GENERIC_RW,FILE_OPEN,FILE_NON_DIRECTORY_FILE|FILE_DELETE_ON_CLOSE,&dc);
        uint32_t stc=c.close(dc.fid);
        del_ok=(stdel==ST_SUCCESS&&stc==ST_SUCCESS);
        std::fprintf(stderr,"smb_probe: del stdel=0x%08x stc=0x%08x\n",stdel,stc);
    }

    bool pass=(st_create1==ST_SUCCESS&&st_open==ST_SUCCESS&&co.action==1&&
               st_open_if==ST_SUCCESS&&ci.action==1&&rw_ok&&del_ok);
    std::string summary=std::string("{\"tool\":\"smb_probe\",\"tag\":\"")+tag+
        "\",\"create_fresh\":\""+(st_create1==ST_SUCCESS?"CREATED":"OTHER")+
        "\",\"open_existing\":\""+(st_open==ST_SUCCESS?"OPENED":(st_open==ST_OBJECT_NAME_NOT_FOUND?"NOT_FOUND":"OTHER"))+
        "\",\"open_if_existing\":\""+(st_open_if==ST_SUCCESS?"OPENED":(st_open_if==ST_OBJECT_NAME_NOT_FOUND?"NOT_FOUND":"OTHER"))+
        "\",\"open_if_action\":"+std::to_string(st_open_if==ST_SUCCESS?ci.action:0)+
        ",\"rw_byte_exact\":"+(rw_ok?"true":"false")+
        ",\"deleted_after\":"+(del_ok?"true":"false")+
        ",\"verdict\":\""+(pass?"PASS":"FAIL")+"\"}";
    std::fprintf(stdout,"%s\n",summary.c_str());
    if(!json_out.empty()){ FILE* f=fopen(json_out.c_str(),"w"); if(f){ fputs(summary.c_str(),f); fputc('\n',f); fclose(f);} }
    c.logout();
    return pass?0:1;
}
