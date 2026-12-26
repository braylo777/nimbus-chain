/* P0-U: fast path + fast skip certificates (Prop. U). n validators, validator CR is crashed (no thread). Per slot the
   leader L = s mod n proposes (unless L == CR). A live validator votes for the proposal if it arrives before
   t0 + DSKIP, else signs SKIP on r_bot = SHA-384(0x03 || t || j). A slot resolves at a validator when q matching
   votes (proposal digest or r_bot) are verified. Safety check: no slot resolves to both outcomes at any two validators. */
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/sha.h>
int sodium_init(void);
int crypto_sign_keypair(unsigned char *pk, unsigned char *sk);
int crypto_sign_detached(unsigned char *sig, unsigned long long *siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk);
int crypto_sign_verify_detached(const unsigned char *sig, const unsigned char *m, unsigned long long mlen, const unsigned char *pk);
#define MAXN 8
static int n, q, SLOTS, CR, BASE = 42000; static double DSKIP;
static unsigned char pk[MAXN][32], sk[MAXN][64]; static int sock[MAXN]; static struct sockaddr_in addr[MAXN];
static _Atomic long cur = -1; static _Atomic int resolved; static _Atomic double T0;
static double *tres; static int *kind; static _Atomic int conflicts;
static double now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1e6 + t.tv_nsec/1e3; }
static void H384(const unsigned char *in, size_t len, unsigned char *out){ SHA512_CTX c; SHA384_Init(&c); SHA384_Update(&c,in,len); SHA384_Final(out,&c); }
typedef struct { uint8_t type, voter; uint16_t pad; uint32_t slot; unsigned char dig[48]; unsigned char hdr[154]; unsigned char sig[64]; } Msg;
static void bcast(int from, Msg *m){ for (int i=0;i<n;i++) if (i != CR) sendto(sock[from], m, sizeof *m, 0, (void*)&addr[i], sizeof addr[i]); }
static void skipdig(uint32_t t, uint8_t j, unsigned char *out){ unsigned char b[10]; b[0]=0x03; memset(b+1,0,8); memcpy(b+1,&t,4); b[9]=j; H384(b,10,out); }
static int TT, TAU, FF; static double DTO; static int *viatc;
static void todig(uint32_t t, uint8_t j, const unsigned char *rep, unsigned char *out){ unsigned char b[58]; b[0]=0x08; memset(b+1,0,8); memcpy(b+1,&t,4); b[9]=j; memcpy(b+10,rep,48); H384(b,58,out); }
static void *validator(void *arg){ int me=(int)(intptr_t)arg; cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(me % 4, &cs); pthread_setaffinity_np(pthread_self(), sizeof cs, &cs);
  long slot=-1; int voted=0, done=0, cntP=0, cntS=0, sentT=0, cntT=0, nd=0; unsigned char dg[MAXN][48]; int dc[MAXN]; unsigned char pdig[48], sdig[48], mydig[48], tpdig[48];
  uint8_t seenP[MAXN], seenS[MAXN], seenT[MAXN]; Msg m;
#define RESET(sv) { slot=(sv); voted=0; done=0; cntP=cntS=0; sentT=0; cntT=0; nd=0; memset(seenP,0,MAXN); memset(seenS,0,MAXN); memset(seenT,0,MAXN); skipdig(slot, slot % n, sdig); memset(pdig,0,48); }
#define SENDT() { if (!voted){ memcpy(mydig,sdig,48); voted=2; } Msg v={0}; v.type=4; v.voter=me; v.slot=slot; memcpy(v.dig,mydig,48); unsigned char td[48]; todig(slot, slot % n, mydig, td); crypto_sign_detached(v.sig,NULL,td,48,sk[me]); sentT=1; bcast(me,&v); }
#define RESOLVE(k, tc) { done=1; tres[slot*n+me] = now() - atomic_load(&T0); kind[slot*n+me] = (k); viatc[slot*n+me] = (tc); atomic_fetch_add(&resolved,1); }
  for (;;){
    long c = atomic_load(&cur); if (c == -2) return NULL;
    if (c > slot) RESET(c);
    double el = now() - atomic_load(&T0);
    if (slot >= 0 && !voted && el > DSKIP){ Msg v={0}; v.type=3; v.voter=me; v.slot=slot; memcpy(v.dig,sdig,48); memcpy(mydig,sdig,48);
      crypto_sign_detached(v.sig,NULL,sdig,48,sk[me]); voted=2; bcast(me,&v); }
    if (slot >= 0 && !done && !sentT && el > DTO) SENDT();
    if (recv(sock[me], &m, sizeof m, MSG_DONTWAIT) != sizeof m) continue;
    if ((long)m.slot > slot) RESET(m.slot);
    if ((long)m.slot != slot) continue;
    if (m.type==1){ if (done || voted || m.hdr[0]!=0x02) continue; unsigned char d[48]; H384(m.hdr,154,d);
      if (crypto_sign_verify_detached(m.sig,d,48,pk[m.voter])) continue; memcpy(pdig,d,48); memcpy(mydig,d,48);
      Msg v={0}; v.type=2; v.voter=me; v.slot=slot; memcpy(v.dig,d,48); crypto_sign_detached(v.sig,NULL,d,48,sk[me]); voted=1; bcast(me,&v); }
    else if (m.type==2 || m.type==3){ if (done) continue; int isP = m.type==2; uint8_t *seen = isP?seenP:seenS; if (seen[m.voter]) continue;
      if (!isP && memcmp(m.dig,sdig,48)) continue;
      if (crypto_sign_verify_detached(m.sig,m.dig,48,pk[m.voter])) continue; seen[m.voter]=1;
      if (isP){ if (!cntP) memcpy(pdig,m.dig,48); else if (memcmp(pdig,m.dig,48)) continue; }
      if ((isP ? ++cntP : ++cntS) == q) RESOLVE(isP ? 1 : 2, 0) }
    else if (m.type==4){ if (seenT[m.voter]) continue; unsigned char td[48]; todig(slot, slot % n, m.dig, td);
      if (crypto_sign_verify_detached(m.sig,td,48,pk[m.voter])) continue; seenT[m.voter]=1; cntT++;
      if (memcmp(m.dig,sdig,48)){ int k=0; while (k<nd && memcmp(dg[k],m.dig,48)) k++; if (k==nd){ memcpy(dg[nd],m.dig,48); dc[nd++]=0; } dc[k]++; }
      if (!sentT) SENDT();
      if (!done && cntT >= TT){ int best=0; for (int k=0;k<nd;k++) if (dc[k]>best) best=dc[k]; RESOLVE(best >= TAU ? 1 : 2, 1) } } } }
static int cmpd(const void*a,const void*b){ double d=*(double*)a-*(double*)b; return d<0?-1:d>0; }
int main(int argc,char**argv){ n=atoi(argv[1]); SLOTS=atoi(argv[2]); DSKIP=atof(argv[3])*1000; CR=atoi(argv[4]); DTO=(argc>5?atof(argv[5]):1.5)*1000; q=(8*n+9)/10; sodium_init();
  FF=(n-1)/3; TT=n-FF; TAU=TT-FF-(n-q); viatc=calloc((size_t)SLOTS*n,sizeof(int));
  tres=calloc((size_t)SLOTS*n,sizeof(double)); kind=calloc((size_t)SLOTS*n,sizeof(int));
  for (int i=0;i<n;i++){ crypto_sign_keypair(pk[i],sk[i]); sock[i]=socket(AF_INET,SOCK_DGRAM,0);
    addr[i]=(struct sockaddr_in){.sin_family=AF_INET,.sin_port=htons(BASE+i),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)}; bind(sock[i],(void*)&addr[i],sizeof addr[i]); }
  pthread_t th[MAXN]; for (int i=0;i<n;i++) if (i!=CR) pthread_create(&th[i],NULL,validator,(void*)(intptr_t)i);
  int live = n - (CR>=0 && CR<n);
  for (int s=0;s<SLOTS;s++){ int L=s%n; atomic_store(&resolved,0); atomic_store(&T0, now()); atomic_store(&cur, s);
    if (L!=CR){ Msg m={0}; m.type=1; m.voter=L; m.slot=s; m.hdr[0]=0x02; memcpy(m.hdr+1,&s,4); m.hdr[9]=L; for (int b=10;b<154;b++) m.hdr[b]=rand();
      unsigned char d[48]; H384(m.hdr,154,d); crypto_sign_detached(m.sig,NULL,d,48,sk[L]); bcast(L,&m); }
    double dl=now()+50000; while (atomic_load(&resolved)<live && now()<dl){ struct timespec z={0,20000}; nanosleep(&z,NULL); }
    int k0=0; for (int i=0;i<n;i++) if (i!=CR && kind[s*n+i]){ if (!k0) k0=kind[s*n+i]; else if (kind[s*n+i]!=k0) atomic_fetch_add(&conflicts,1); } }
  atomic_store(&cur,-2); for (int i=0;i<n;i++) if (i!=CR) pthread_join(th[i],NULL);
  int fastP=0, fastS=0, tcP=0, tcS=0, miss=0, spurious=0; double *a=malloc(sizeof(double)*SLOTS*n), *b=malloc(sizeof(double)*SLOTS*n), *tc=malloc(sizeof(double)*SLOTS*n); int na=0, nb=0, nt=0;
  for (int s=0;s<SLOTS;s++) for (int i=0;i<n;i++){ if (i==CR) continue; int K=kind[s*n+i]; if (!K){ miss++; continue; }
    if (viatc[s*n+i]){ if (K==1) tcP++; else tcS++; tc[nt++]=tres[s*n+i]; continue; }
    if (K==1){ fastP++; a[na++]=tres[s*n+i]; } else { fastS++; if (s%n==CR) b[nb++]=tres[s*n+i]; else spurious++; } }
  qsort(a,na,sizeof(double),cmpd); qsort(b,nb,sizeof(double),cmpd); qsort(tc,nt,sizeof(double),cmpd);
  printf("tcproto n=%d q=%d t=%d tau=%d dskip=%.0fus dto=%.0fus: fast-P %d (p50 %.0f p99 %.0f) | fast-skip on crashed leader %d (p50 %.0f p99 %.0f) | spurious fast-skip %d | via TC: P %d, skip %d (p50 %.0f p99 %.0f) | unresolved %d | conflicts %d\n",
    n,q,TT,TAU,DSKIP,DTO,fastP,na?a[na/2]:0,na?a[(int)(na*.99)]:0,nb,nb?b[nb/2]:0,nb?b[(int)(nb*.99)]:0,spurious,tcP,tcS,nt?tc[nt/2]:0,nt?tc[(int)(nt*.99)]:0,miss,conflicts);
  return 0; }
