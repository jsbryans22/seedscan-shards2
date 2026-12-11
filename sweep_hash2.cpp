// sweep_hash2: correctness-patched O(1) Profanity offset-table engine.
//
// DIFFERENCE vs sweep_hash (i114260, md5 5440ae5c...): sweep_hash fed
// `secp256k1_pubkey.data` straight into keccak256 as if it were the standard
// big-endian x||y serialisation, and memcpy'd raw big-endian cfg coordinates
// into `.data`.  On this libsecp256k1 build `.data` stores each coordinate
// BYTE-REVERSED, so keccak(.data) yields keccak(reverse(x)||reverse(y))[12:]
// -- the "reversed-basis" hash (ef22ab9b for key ...cbc, 5840003c for key
// ...cc1) -- which is NOT the real address.  sweep_hash2 normalises through
// SECP256K1 standard serialisation (0x04||x||y) EVERYWHERE: table fingerprint,
// candidate fingerprint and the final keccak(x||y)[12:] confirmation.
//
// Semantics unchanged from sweep_hash/sweep_prog: for seed s,
//   key0 = big-endian concat of mt19937_64(s) 4x64-bit outputs (d||c||b||a);
//   table entry (j,f) <=> point KNOWN_j - f*2^192*G, candidate key = key0 + f*2^192 + r;
//   for r in [0,RMAX) test P = key0*G + r*G against the O(1) hash table.
//
// CLI: sweep_hash2 start count threads [FMAX [RMAX]]
//      sweep_hash2 --selftest        (planted seed=12345 f=3 r=7)
//      sweep_hash2 --verify [N]      (hash table vs sorted lower_bound)
//      basis-only utility: --basis key_hex
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <vector>
#include <string>
#include <thread>
#include <atomic>
#include <mutex>
#include <chrono>
#include <algorithm>
#include <array>
#include <random>
#include <secp256k1.h>
#include "keccak.h"

static secp256k1_pubkey G, NEGH;
struct Ent { uint64_t fp; uint32_t id; };
static uint32_t FMAX = 4177920u;
static int RMAX = 4;
static std::string CFFILE = "sweep_cfg.txt";
static secp256k1_context* g_ctx = nullptr;

// ---- O(1) hash table ------------------------------------------------------
static std::vector<uint64_t> HT;      // 0 empty | ((fp>>HLOG)<<IDBITS) | (id+1)
static std::vector<Ent> BTAB;
static int USE_BSEARCH = 0;
static uint64_t HMASK = 0;
static int HLOG = 0, IDBITS = 0;
static size_t ENTRIES = 0;

struct Known { std::string name; unsigned char h160[20]; unsigned char x[32]; unsigned char y[32]; };
static std::vector<Known> KNOWNS;
static std::vector<std::array<unsigned char,20>> PLAINS;
static std::atomic<int> g_stop(0);
static std::mutex g_mtx;
static std::atomic<size_t> g_built(0);
static std::atomic<uint64_t> g_last_hit_seed(0);
static std::atomic<int> g_last_hit_f(-1);
static std::atomic<int> g_last_hit_r(-1);
static std::string FOUT = "FOUND.txt";

static inline uint64_t loadbe64(const unsigned char*p){ uint64_t v=0; for(int i=0;i<8;i++) v=(v<<8)|p[i]; return v; }
static inline void be64(unsigned char*p,uint64_t v){for(int i=7;i>=0;i--){p[i]=v&0xff;v>>=8;}}

static void hex2bin(const char*h, unsigned char*o, int n){
  for(int i=0;i<n;i++){ unsigned v; sscanf(h+2*i,"%2x",&v); o[i]=(unsigned char)v; }
}
static std::string bin2hex(const unsigned char*b,int n){ static const char*H="0123456789abcdef"; std::string s; s.resize(2*n); for(int i=0;i<n;i++){s[2*i]=H[b[i]>>4];s[2*i+1]=H[b[i]&15];} return s; }

static secp256k1_context* newctx(){ return secp256k1_context_create(SECP256K1_CONTEXT_SIGN|SECP256K1_CONTEXT_VERIFY); }

// --- THE FIX: standard uncompressed serialisation (0x04||x||y), big-endian ---
static inline int pub_ser(secp256k1_context*ctx, const secp256k1_pubkey*P, unsigned char out[65]){
  size_t l=65;
  return secp256k1_ec_pubkey_serialize(ctx,out,&l,P,SECP256K1_EC_UNCOMPRESSED);
}
static inline int pub_parse(secp256k1_context*ctx, const unsigned char in[65], secp256k1_pubkey*P){
  return secp256k1_ec_pubkey_parse(ctx,P,in,65);
}
static inline uint64_t fp_of(secp256k1_context*ctx, const secp256k1_pubkey*P){
  unsigned char s[65]; if(!pub_ser(ctx,P,s)) return 0;
  return loadbe64(s+1);           // first 8 bytes of standard big-endian X
}

static inline int addr_add(secp256k1_context*ctx, const secp256k1_pubkey*a, const secp256k1_pubkey*b, secp256k1_pubkey*out){
  const secp256k1_pubkey* arr[2]={a,b};
  return secp256k1_ec_pubkey_combine(ctx,out,arr,2);
}

// comb table: COMB[j*65536 + d] = d * 2^(16j) * G
static std::vector<secp256k1_pubkey> COMB;
static void build_comb(secp256k1_context*ctx){
  COMB.resize(16ULL*65536);
  unsigned char one[32]; memset(one,0,32); one[31]=1;
  secp256k1_pubkey base; secp256k1_ec_pubkey_create(ctx,&base,one);
  for(int j=0;j<16;j++){
    secp256k1_pubkey cur=base;
    for(int d=1; d<65536; d++){ COMB[(size_t)j*65536+d]=cur; secp256k1_pubkey o; addr_add(ctx,&cur,&base,&o); cur=o; }
    if(j<15){ for(int t=0;t<16;t++){ secp256k1_pubkey o; addr_add(ctx,&base,&base,&o); base=o; } }
  }
}
static inline int comb_mul(secp256k1_context*ctx, const unsigned char key[32], secp256k1_pubkey*out){
  const secp256k1_pubkey* arr[16]; int n=0;
  for(int j=0;j<16;j++){ unsigned d=((unsigned)key[30-2*j]<<8)|key[31-2*j]; if(d) arr[n++]=&COMB[(size_t)j*65536+d]; }
  if(n==0) return 0;
  return secp256k1_ec_pubkey_combine(ctx,out,arr,(size_t)n);
}

static void load_cfg(){
  const char* env=getenv("CFFILE"); if(env&&*env) CFFILE=env;
  const char* fo=getenv("FOUT"); if(fo&&*fo) FOUT=fo;
  FILE*f=fopen(CFFILE.c_str(),"r"); if(!f){fprintf(stderr,"no cfg %s\n",CFFILE.c_str());exit(1);} char line[2048];
  while(fgets(line,sizeof(line),f)){
    char typ[32]; if(sscanf(line,"%31s",typ)!=1) continue;
    if(!strcmp(typ,"PLAIN")){ char h[128]; if(sscanf(line,"%*s %127s",h)==1){ std::array<unsigned char,20> a; hex2bin(h,a.data(),20); PLAINS.push_back(a);} }
    else if(!strcmp(typ,"KNOWN")){ char nm[64],h[128],x[128],y[128]; if(sscanf(line,"%*s %63s %127s %127s %127s",nm,h,x,y)==4){ Known k; k.name=nm; hex2bin(h,k.h160,20); hex2bin(x,k.x,32); hex2bin(y,k.y,32); KNOWNS.push_back(k);} }
  }
  fclose(f);
  printf("cfg: %zu plain, %zu known (file=%s)\n",PLAINS.size(),KNOWNS.size(),CFFILE.c_str());
}

static inline void hinsert(uint64_t fp, uint32_t id){
  uint64_t idx = fp & HMASK;
  uint64_t rem = fp >> HLOG;
  uint64_t val = (rem << IDBITS) | (uint64_t)(id + 1);
  for(;;){ uint64_t v = HT[idx]; if(v == 0){ HT[idx] = val; return; } idx = (idx + 1) & HMASK; }
}

static secp256k1_pubkey parse_known(secp256k1_context*ctx, const Known&k, int*ok){
  unsigned char ser[65]; ser[0]=0x04; memcpy(ser+1,k.x,32); memcpy(ser+33,k.y,32);
  secp256k1_pubkey T; memset(&T,0,sizeof(T));
  int r=pub_parse(ctx,ser,&T); if(ok)*ok=r; return T;
}

static void validate_knowns(secp256k1_context*ctx){
  int bad=0;
  for(auto&k: KNOWNS){
    int ok=0; secp256k1_pubkey T=parse_known(ctx,k,&ok);
    if(!ok){ printf("KNOWN %-10s PARSE_FAIL\n",k.name.c_str()); bad++; continue; }
    unsigned char ser[65]; if(!pub_ser(ctx,&T,ser)){ printf("KNOWN %-10s SER_FAIL\n",k.name.c_str()); bad++; continue; }
    unsigned char h[32]; keccak256(ser+1,64,h);
    int m = memcmp(h+12,k.h160,20)==0;
    printf("KNOWN %-10s cfg=%s derived=%s => %s\n",k.name.c_str(),bin2hex(k.h160,20).c_str(),bin2hex(h+12,20).c_str(), m?"MATCH":"MISMATCH");
    if(!m) bad++;
  }
  printf("validate_knowns: %zu targets, %d mismatch\n",KNOWNS.size(),bad);
}

static void build_table(secp256k1_context*ctx){
  validate_knowns(ctx);
  size_t total=(size_t)KNOWNS.size()*(size_t)FMAX;
  ENTRIES = total;
  fprintf(stderr,"building offset table: %zu entries (FMAX=%u RMAX=%d) [hash mode, standard-serialisation, low-mem]\n",total,FMAX,RMAX);
  // low-memory: store only the 8-byte fingerprint; id == index (entries are laid out j*FMAX+f).
  std::vector<uint64_t> fps(total);
  auto t0=std::chrono::steady_clock::now();
  std::vector<std::thread> th;
  for(size_t j=0;j<KNOWNS.size();j++){
    th.emplace_back([ctx,j,&fps](){
      int ok=0; secp256k1_pubkey T=parse_known(ctx,KNOWNS[j],&ok);
      if(!ok){ fprintf(stderr,"FATAL: cannot parse KNOWN %s pubkey\n",KNOWNS[j].name.c_str()); }
      for(uint32_t f=0; f<FMAX; f++){
        fps[(size_t)j*FMAX+f] = fp_of(ctx,&T);
        g_built.fetch_add(1, std::memory_order_relaxed);
        if(f+1<FMAX){ secp256k1_pubkey o; if(!addr_add(ctx,&T,&NEGH,&o)){ memset(&o,0,sizeof(o)); } T=o; }
      }
    });
  }
  std::thread rep([t0,total](){
    int tick=0;
    while(g_built.load(std::memory_order_relaxed) < total){
      std::this_thread::sleep_for(std::chrono::seconds(2));
      if(++tick % 5) continue;
      size_t b=g_built.load(std::memory_order_relaxed);
      double sec=std::chrono::duration<double>(std::chrono::steady_clock::now()-t0).count();
      fprintf(stderr,"table progress %zu/%zu (%.1f%%) elapsed=%.0fs\n",b,total,100.0*(double)b/(double)total,sec);
    }
  });
  for(auto&t:th)t.join();
  rep.join();
  fprintf(stderr,"table entries done; building hash table for %zu entries\n",total);
  // target load 0.62 (slots >= total*1.6); cap 2^28. 2^27 = 1.07GB for 75.2M entries.
  int lg=1; while(((size_t)1<<lg) < total*8/5) lg++;
  if(lg>28) lg=28;
  HLOG=lg; HMASK=((uint64_t)1<<lg)-1;
  IDBITS=1; while(((size_t)1<<IDBITS) < total) IDBITS++;
  if(IDBITS > HLOG){ fprintf(stderr,"FATAL: idbits %d > hlog %d\n",IDBITS,HLOG); exit(1);}
  if(USE_BSEARCH){
    fprintf(stderr,"[hash mode disabled: sorted binary-search table]\n");
    BTAB.resize(total);
    for(size_t i=0;i<total;i++){ BTAB[i].fp=fps[i]; BTAB[i].id=(uint32_t)i; }
    std::vector<uint64_t>().swap(fps);
    std::sort(BTAB.begin(),BTAB.end(),[](const Ent&a,const Ent&b){return a.fp<b.fp;});
  } else {
    HT.assign((size_t)1<<lg, 0);
    for(size_t i=0;i<total;i++) hinsert(fps[i], (uint32_t)i);
    std::vector<uint64_t>().swap(fps);
  }
  auto t1=std::chrono::steady_clock::now();
  fprintf(stderr,"table built+hashed in %.1fs (slots=2^%d load=%.2f idbits=%d mem=%.2fGB)\n",
          std::chrono::duration<double>(t1-t0).count(), HLOG, (double)total/(double)((size_t)1<<lg), IDBITS,
          (double)HT.size()*8.0/1e9);
}

// secp256k1 order n words (big-endian)
static const uint64_t SECP_N[4]={0xFFFFFFFFFFFFFFFFULL,0xFFFFFFFFFFFFFFFEULL,0xBAAEDCE6AF48A03BULL,0xBFD25E8CD0364141ULL};

static void sub_n_if_ge(unsigned char kb[32]){
  uint64_t w[4];
  for(int i=0;i<4;i++){ uint64_t v=0; for(int b=0;b<8;b++) v=(v<<8)|kb[i*8+b]; w[i]=v; }
  int ge=1;
  for(int i=0;i<4;i++){ if(w[i]>SECP_N[i]){ge=1;break;} if(w[i]<SECP_N[i]){ge=0;break;} }
  if(!ge) return;
  uint64_t borrow=0;
  for(int i=3;i>=0;i--){ uint64_t a=w[i], b=SECP_N[i], r=a-b-borrow; borrow = (a < b+borrow) || (b+borrow < b); w[i]=r; }
  for(int i=0;i<4;i++){ for(int b=7;b>=0;b--){ kb[i*8+b]=w[i]&0xff; w[i]>>=8; } }
}

static void verify_hit(secp256k1_context*ctx, const unsigned char key0[32], uint32_t j, uint32_t f, int r, uint64_t seed){
  unsigned char kb[32]; memcpy(kb,key0,32);
  uint64_t w[4];
  for(int i=0;i<4;i++){ uint64_t v=0; for(int b=0;b<8;b++) v=(v<<8)|kb[i*8+b]; w[i]=v; }
  uint64_t carry;
  { uint64_t old=w[3]; w[3]=old+(uint64_t)r; carry=(w[3]<old); }
  { uint64_t old=w[2]; w[2]=old+carry; carry=(w[2]<old); }
  { uint64_t old=w[1]; w[1]=old+carry; carry=(w[1]<old); }
  { uint64_t old=w[0]; w[0]=old+carry+(uint64_t)f; }
  for(int i=0;i<4;i++){ for(int b=7;b>=0;b--){ kb[i*8+b]=w[i]&0xff; w[i]>>=8; } }
  sub_n_if_ge(kb);
  secp256k1_pubkey P;
  if(!secp256k1_ec_pubkey_create(ctx,&P,kb)) return;
  unsigned char ser[65]; if(!pub_ser(ctx,&P,ser)) return;
  unsigned char h[32]; keccak256(ser+1,64,h);
  if(memcmp(h+12, KNOWNS[j].h160, 20)==0){
    std::lock_guard<std::mutex> lk(g_mtx);
    std::string line = "FOUND target="+KNOWNS[j].name+" seed="+std::to_string(seed)+" f="+std::to_string(f)+" r="+std::to_string(r)+" key="+bin2hex(kb,32)+" hash160="+bin2hex(h+12,20)+"\n";
    printf("%s",line.c_str()); fflush(stdout);
    FILE*fo=fopen(FOUT.c_str(),"a"); if(fo){fputs(line.c_str(),fo); fclose(fo);}
    g_last_hit_seed.store(seed); g_last_hit_f.store((int)f); g_last_hit_r.store(r);
    g_stop.store(1);
  }
}

static void check_point(secp256k1_context*ctx, const secp256k1_pubkey*P, const unsigned char key0[32], int r, uint64_t seed){
  uint64_t fp=fp_of(ctx,P);
  if(USE_BSEARCH){
    auto it=std::lower_bound(BTAB.begin(),BTAB.end(),fp,[](const Ent&e,uint64_t v){return e.fp<v;});
    while(it!=BTAB.end()&&it->fp==fp){
      uint32_t id=it->id; uint32_t j=id/FMAX, f=id%FMAX;
      verify_hit(ctx,key0,j,f,r,seed);
      if(g_stop.load(std::memory_order_relaxed)) return;
      ++it;
    }
    return;
  }
  uint64_t idx = fp & HMASK;
  uint64_t rem = fp >> HLOG;
  for(;;){
    uint64_t v = HT[idx];
    if(v == 0) break;
    if((v >> IDBITS) == rem){
      uint32_t id = (uint32_t)(v & ((((uint64_t)1)<<IDBITS)-1)) - 1;
      uint32_t j = id / FMAX; uint32_t f = id % FMAX;
      verify_hit(ctx,key0,j,f,r,seed);
      if(g_stop.load(std::memory_order_relaxed)) return;
    }
    idx = (idx + 1) & HMASK;
  }
}

static void process_range(uint64_t s0, uint64_t s1, unsigned long long* outcount){
  secp256k1_context*ctx=newctx();
  unsigned char key[32];
  unsigned long long cnt=0;
  for(uint64_t seed=s0; seed<s1; seed++){
    if(g_stop.load(std::memory_order_relaxed)) break;
    std::mt19937_64 eng((uint64_t)seed);
    uint64_t a=eng(),b=eng(),c=eng(),d=eng();
    be64(key,d); be64(key+8,c); be64(key+16,b); be64(key+24,a);
    secp256k1_pubkey P0;
    if(!comb_mul(ctx,key,&P0)) continue;
    secp256k1_pubkey P=P0;
    for(int r=0;r<RMAX;r++){
      if(r>0){ secp256k1_pubkey o; if(!addr_add(ctx,&P,&G,&o)) break; P=o; }
      check_point(ctx,&P,key,r,seed);
      if(g_stop.load(std::memory_order_relaxed)) break;
    }
    if(!g_stop.load(std::memory_order_relaxed)){
      unsigned char ser[65];
      if(pub_ser(ctx,&P0,ser)){
        unsigned char h[32]; keccak256(ser+1,64,h);
        for(auto& t: PLAINS){ if(memcmp(h+12,t.data(),20)==0){
          std::lock_guard<std::mutex> lk(g_mtx);
          std::string line="FOUND_PLAIN seed="+std::to_string(seed)+" key="+bin2hex(key,32)+" hash160="+bin2hex(h+12,20)+"\n";
          printf("%s",line.c_str()); fflush(stdout);
          FILE*fo=fopen(FOUT.c_str(),"a"); if(fo){fputs(line.c_str(),fo);fclose(fo);} g_stop.store(1);
        }}
      }
    }
    cnt++;
  }
  *outcount=cnt;
  secp256k1_context_destroy(ctx);
}

// derive pubkey from a 32-byte private key and return standard h160
static void basis_dump(const char* keyhex){
  hex2bin(keyhex, (unsigned char*)NULL, 0); // noop to keep signature
}

static void selftest(){
  printf("=== SELFTEST (hash, standard-serialisation) ===\n");
  secp256k1_context*ctx=newctx();
  memset(&G,0,sizeof(G)); unsigned char one[32]; memset(one,0,32); one[31]=1; secp256k1_ec_pubkey_create(ctx,&G,one);
  { unsigned char hk[32]; memset(hk,0,32); hk[7]=1; secp256k1_pubkey H; secp256k1_ec_pubkey_create(ctx,&H,hk); NEGH=H; secp256k1_ec_pubkey_negate(ctx,&NEGH); }
  build_comb(ctx);
  uint64_t seedstar=12345; uint32_t fstar=3; int rstar=7;
  FMAX=2000; RMAX=8;
  unsigned char key[32]; { std::mt19937_64 e(seedstar); uint64_t a=e(),b=e(),c=e(),d=e(); be64(key,d);be64(key+8,c);be64(key+16,b);be64(key+24,a); }
  unsigned char kb[32]; memcpy(kb,key,32);
  uint64_t w[4]; for(int i=0;i<4;i++){uint64_t v=0;for(int b=0;b<8;b++)v=(v<<8)|kb[i*8+b];w[i]=v;}
  { uint64_t old=w[3]; w[3]=old+(uint64_t)rstar; uint64_t cy=(w[3]<old); old=w[2];w[2]=old+cy;cy=(w[2]<old); old=w[1];w[1]=old+cy;cy=(w[1]<old); old=w[0]; w[0]=old+cy+fstar; }
  for(int i=0;i<4;i++){for(int b=7;b>=0;b--){kb[i*8+b]=w[i]&0xff;w[i]>>=8;}}
  secp256k1_pubkey Q; if(!secp256k1_ec_pubkey_create(ctx,&Q,kb)){printf("selftest key invalid\n");return;}
  unsigned char ser[65]; pub_ser(ctx,&Q,ser);
  unsigned char h[32]; keccak256(ser+1,64,h);
  Known k; k.name="SYNTH"; memcpy(k.h160,h+12,20); memcpy(k.x,ser+1,32); memcpy(k.y,ser+33,32);
  KNOWNS.clear(); KNOWNS.push_back(k);
  printf("plant: seed=%llu f=%u r=%d privkey=%s\n",(unsigned long long)seedstar,fstar,rstar,bin2hex(kb,32));
  printf("plant: standard pubx=%s\n",bin2hex(ser+1,32));
  printf("plant: standard h160=%s\n",bin2hex(h+12,20));
  build_table(ctx);
  g_stop.store(0);
  unsigned long long cnt=0;
  auto t0=std::chrono::steady_clock::now();
  process_range(0,200000,&cnt);
  double sec=std::chrono::duration<double>(std::chrono::steady_clock::now()-t0).count();
  uint64_t fs=g_last_hit_seed.load(); int ff=g_last_hit_f.load(), fr=g_last_hit_r.load();
  printf("selftest: expected seed=%llu f=%u r=%d got seed=%llu f=%d r=%d scanned=%llu %.2fs (%.0f seeds/s 1thr) => %s\n",
    (unsigned long long)seedstar,fstar,rstar,(unsigned long long)fs,ff,fr,cnt,sec,cnt/sec,
    (fs==seedstar&&ff==(int)fstar&&fr==rstar)?"PASS":"FAIL");
}

// verify hash lookup returns exactly the same candidate id sets as lower_bound.
static void verify(int N){
  printf("=== VERIFY hash-vs-binarysearch (standard-serialisation) ===\n");
  secp256k1_context*ctx=newctx();
  memset(&G,0,sizeof(G)); unsigned char one[32]; memset(one,0,32); one[31]=1; secp256k1_ec_pubkey_create(ctx,&G,one);
  { unsigned char hk[32]; memset(hk,0,32); hk[7]=1; secp256k1_pubkey H; secp256k1_ec_pubkey_create(ctx,&H,hk); NEGH=H; secp256k1_ec_pubkey_negate(ctx,&NEGH); }
  build_comb(ctx);
  if(KNOWNS.empty()){ Known k; k.name="V"; memset(&k,0,sizeof(k)); unsigned char key[32]; memset(key,0,32); key[31]=7; secp256k1_pubkey Q; secp256k1_ec_pubkey_create(ctx,&Q,key); unsigned char s[65]; pub_ser(ctx,&Q,s); memcpy(k.x,s+1,32); memcpy(k.y,s+33,32); KNOWNS.push_back(k); }
  build_table(ctx);
  // rebuild sorted copy locally for comparison
  std::vector<Ent> sorted; sorted.reserve(ENTRIES);
  for(size_t j=0;j<KNOWNS.size();j++){
    int ok=0; secp256k1_pubkey T=parse_known(ctx,KNOWNS[j],&ok);
    for(uint32_t f=0;f<FMAX;f++){ sorted.push_back(Ent{fp_of(ctx,&T),(uint32_t)((size_t)j*FMAX+f)});
      if(f+1<FMAX){ secp256k1_pubkey o; addr_add(ctx,&T,&NEGH,&o); T=o; } }
  }
  std::sort(sorted.begin(),sorted.end(),[](const Ent&a,const Ent&b){return a.fp<b.fp;});
  std::mt19937_64 rng(1234567);
  long long bad=0, checked=0;
  for(int i=0;i<N;i++){
    uint64_t fp=rng();
    std::vector<uint32_t> a,b;
    { auto it=std::lower_bound(sorted.begin(),sorted.end(),fp,[](const Ent&e,uint64_t v){return e.fp<v;});
      while(it!=sorted.end()&&it->fp==fp){a.push_back(it->id);++it;} }
    { uint64_t idx=fp&HMASK, rem=fp>>HLOG;
      for(;;){ uint64_t v=HT[idx]; if(!v)break; if((v>>IDBITS)==rem){ b.push_back((uint32_t)(v&((((uint64_t)1)<<IDBITS)-1))-1);} idx=(idx+1)&HMASK; } }
    std::sort(a.begin(),a.end()); std::sort(b.begin(),b.end());
    checked++; if(a!=b){bad++; if(bad<5)printf("MISMATCH fp=%llx\n",(unsigned long long)fp);}
  }
  size_t ns=ENTRIES<200000?ENTRIES:200000;
  for(size_t i=0;i<ns;i++){
    uint64_t fp=sorted[(rng()%ENTRIES)].fp;
    std::vector<uint32_t> a,b;
    { auto it=std::lower_bound(sorted.begin(),sorted.end(),fp,[](const Ent&e,uint64_t v){return e.fp<v;});
      while(it!=sorted.end()&&it->fp==fp){a.push_back(it->id);++it;} }
    { uint64_t idx=fp&HMASK, rem=fp>>HLOG;
      for(;;){ uint64_t v=HT[idx]; if(!v)break; if((v>>IDBITS)==rem){ b.push_back((uint32_t)(v&((((uint64_t)1)<<IDBITS)-1))-1);} idx=(idx+1)&HMASK; } }
    std::sort(a.begin(),a.end()); std::sort(b.begin(),b.end());
    checked++; if(a!=b){bad++; if(bad<5)printf("MISMATCH(hit) fp=%llx\n",(unsigned long long)fp);}
  }
  printf("verify: entries=%zu checked=%lld bad=%lld => %s\n",ENTRIES,checked,bad,bad==0?"PASS":"FAIL");
}

static void basis_mode(const char* keyhex){
  secp256k1_context*ctx=newctx();
  unsigned char kb[32]; if(strlen(keyhex)!=64){printf("need 32-byte hex\n");return;} hex2bin(keyhex,kb,32);
  secp256k1_pubkey P; if(!secp256k1_ec_pubkey_create(ctx,&P,kb)){printf("bad key\n");return;}
  unsigned char ser[65]; pub_ser(ctx,&P,ser);
  unsigned char h[32]; keccak256(ser+1,64,h);
  unsigned char hd[32]; keccak256(P.data,64,hd);
  unsigned char revx[32]; for(int i=0;i<32;i++) revx[i]=ser[1+31-i];
  unsigned char revy[32]; for(int i=0;i<32;i++) revy[i]=ser[33+31-i];
  printf("privkey          %s\n",keyhex);
  printf(".data[0..32]     %s\n",bin2hex(P.data,32).c_str());
  printf(".data[32..64]    %s\n",bin2hex(P.data+32,32).c_str());
  printf("serialized x     %s\n",bin2hex(ser+1,32).c_str());
  printf("serialized y     %s\n",bin2hex(ser+33,32).c_str());
  printf("data_x == reverse(x): %s   data_y == reverse(y): %s\n",
         memcmp(P.data,revx,32)==0?"YES":"no", memcmp(P.data+32,revy,32)==0?"YES":"no");
  printf("h160 keccak(.data)[12:]   = %s  (reversed-basis / sweep_hash bug)\n",bin2hex(hd+12,20).c_str());
  printf("h160 keccak(x||y) [12:]   = %s  (STANDARD / real address)\n",bin2hex(h+12,20).c_str());
}

int main(int argc,char**argv){
  if(argc>1 && !strcmp(argv[1],"--selftest")){ selftest(); return 0; }
  if(argc>1 && !strcmp(argv[1],"--verify")){ if(argc>2) FMAX=(uint32_t)strtoul(argv[2],0,0);
    if(argc>3) CFFILE=argv[3];
    // load KNOWNs from cfg if provided
    if(argc>3){ load_cfg(); }
    verify(argc>4?atoi(argv[4]):200000); return 0; }
  if(argc>1 && !strcmp(argv[1],"--basis")){ basis_mode(argv[2]); return 0; }
  uint64_t start = argc>1? strtoull(argv[1],0,0):0;
  uint64_t count = argc>2? strtoull(argv[2],0,0):(1ULL<<32);
  int nthr = argc>3? atoi(argv[3]):24;
  if(argc>4) FMAX = (uint32_t)strtoul(argv[4],0,0);
  if(argc>5) RMAX = atoi(argv[5]);
  if(getenv("LOOKUP") && !strcmp(getenv("LOOKUP"),"bsearch")) USE_BSEARCH=1;
  load_cfg();
  secp256k1_context*ctx=newctx();
  memset(&G,0,sizeof(G)); unsigned char one[32]; memset(one,0,32); one[31]=1; secp256k1_ec_pubkey_create(ctx,&G,one);
  { unsigned char hk[32]; memset(hk,0,32); hk[7]=1; secp256k1_pubkey H; secp256k1_ec_pubkey_create(ctx,&H,hk); NEGH=H; secp256k1_ec_pubkey_negate(ctx,&NEGH); }
  auto tb0=std::chrono::steady_clock::now();
  build_comb(ctx);
  fprintf(stderr,"comb built in %.1fs\n",std::chrono::duration<double>(std::chrono::steady_clock::now()-tb0).count());
  build_table(ctx);
  fprintf(stderr,"starting sweep start=%llu count=%llu threads=%d FMAX=%u RMAX=%d FOUT=%s\n",(unsigned long long)start,(unsigned long long)count,nthr,FMAX,RMAX,FOUT.c_str());
  std::atomic<uint64_t> next(start);
  std::atomic<uint64_t> done(0);
  const uint64_t CHUNK=1u<<20;
  std::vector<std::thread> th;
  auto t0=std::chrono::steady_clock::now();
  for(int i=0;i<nthr;i++){
    th.emplace_back([&](){
      unsigned long long c=0;
      while(!g_stop.load()){
        uint64_t s0=next.fetch_add(CHUNK);
        if(s0>=start+count) break;
        uint64_t s1=s0+CHUNK; if(s1>start+count) s1=start+count;
        process_range(s0,s1,&c);
        done.fetch_add(s1-s0);
      }
    });
  }
  while(true){
    std::this_thread::sleep_for(std::chrono::seconds(10));
    uint64_t dn=done.load();
    double sec=std::chrono::duration<double>(std::chrono::steady_clock::now()-t0).count();
    fprintf(stderr,"progress %llu/%llu (%.2f%%) rate=%.0f/s elapsed=%.0fs\n",(unsigned long long)dn,(unsigned long long)count,100.0*dn/count,dn/sec,sec);
    if(dn>=count || g_stop.load()) break;
  }
  g_stop.store(1);
  for(auto&t:th) t.join();
  fprintf(stderr,"DONE or stop. done=%llu\n",(unsigned long long)done.load());
  return 0;
}
