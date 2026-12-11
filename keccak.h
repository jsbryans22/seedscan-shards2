/* Keccak-256 (original padding 0x01) - public-domain style tiny implementation */
#include <stdint.h>
#include <string.h>
static inline uint64_t rol(uint64_t x,int n){return (x<<n)|(x>>(64-n));}
static const uint64_t RC[24]={
0x0000000000000001ULL,0x0000000000008082ULL,0x800000000000808aULL,0x8000000080008000ULL,
0x000000000000808bULL,0x0000000080000001ULL,0x8000000080008081ULL,0x8000000000008009ULL,
0x000000000000008aULL,0x0000000000000088ULL,0x0000000080008009ULL,0x000000008000000aULL,
0x000000008000808bULL,0x800000000000008bULL,0x8000000000008089ULL,0x8000000000008003ULL,
0x8000000000008002ULL,0x8000000000000080ULL,0x000000000000800aULL,0x800000008000000aULL,
0x8000000080008081ULL,0x8000000000008080ULL,0x0000000080000001ULL,0x8000000080008008ULL};
static void keccakf(uint64_t *s){
  uint64_t t,B[25]; int r;
  static const int rotc[24]={1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44};
  static const int piln[24]={10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1};
  for(r=0;r<24;r++){
    uint64_t C[5],D[5];
    for(int x=0;x<5;x++) C[x]=s[x]^s[x+5]^s[x+10]^s[x+15]^s[x+20];
    for(int x=0;x<5;x++){D[x]=C[(x+4)%5]^rol(C[(x+1)%5],1);}
    for(int x=0;x<5;x++)for(int y=0;y<25;y+=5)s[y+x]^=D[x];
    t=s[1];
    for(int i=0;i<24;i++){int j=piln[i];B[0]=s[j];s[j]=rol(t,rotc[i]);t=B[0];}
    for(int x=0;x<5;x++)for(int y=0;y<25;y+=5)B[y+x]=s[y+x]^((~s[(x+1)%5+y])&s[(x+2)%5+y]);
    for(int x=0;x<5;x++)for(int y=0;y<25;y+=5)s[y+x]=B[y+x];
    s[0]^=RC[r];
  }
}
static inline void keccak256(const uint8_t *in,size_t len,uint8_t *out){
  uint64_t s[25]; memset(s,0,sizeof(s));
  size_t rate=136; uint8_t block[136];
  while(len>=rate){
    for(int i=0;i<17;i++){uint64_t v;memcpy(&v,in+8*i,8);s[i]^=v;}
    keccakf(s); in+=rate; len-=rate;
  }
  memset(block,0,rate); memcpy(block,in,len); block[len]=0x01; block[rate-1]|=0x80;
  for(int i=0;i<17;i++){uint64_t v;memcpy(&v,block+8*i,8);s[i]^=v;}
  keccakf(s);
  memcpy(out,s,32);
}
