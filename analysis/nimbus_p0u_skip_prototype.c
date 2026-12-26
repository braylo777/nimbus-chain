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
static void *validator(void *arg){ int me=(int)(intptr_t)arg; cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(me % 4, &cs); pthread_setaffinity_np(pthread_self(), sizeof cs, &cs);
  long slot=-1; int voted=0, done=0, cntP=0, cntS=0; unsigned char pdig[48], sdig[48]; uint8_t seenP[MAXN], seenS[MAXN]; Msg m;
  for (;;){
    long c = atomic_load(&cur); if (c == -2) return NULL;
    if (c > slot){ slot=c; voted=0; done=0; cntP=cntS=0; memset(seenP,0,sizeof seenP); memset(seenS,0,sizeof seenS); skipdig(slot, slot % n, sdig); memset(pdig,0,48); }
    if (slot >= 0 && !voted && now() - atomic_load(&T0) > DSKIP){ Msg v={0}; v.type=3; v.voter=me; v.slot=slot; memcpy(v.dig,sdig,48);
      crypto_sign_detached(v.sig,NULL,sdig,48,sk[me]); voted=1; bcast(me,&v); }
    if (recv(sock[me], &m, sizeof m, MSG_DONTWAIT) != sizeof m) continue;
    if ((long)m.slot > slot){ c = m.slot; int keep = 1; (void)keep;
      slot=c; voted=0; done=0; cntP=cntS=0; memset(seenP,0,sizeof seenP); memset(seenS,0,sizeof seenS); skipdig(slot, slot % n, sdig); memset(pdig,0,48); }
    if ((long)m.slot != slot || done) continue;
    if (m.type==1){ if (m.hdr[0]!=0x02 || voted) continue; unsigned char d[48]; H384(m.hdr,154,d);
      if (crypto_sign_verify_detached(m.sig,d,48,pk[m.voter])) continue; memcpy(pdig,d,48);
      Msg v={0}; v.type=2; v.voter=me; v.slot=slot; memcpy(v.dig,d,48); crypto_sign_detached(v.sig,NULL,d,48,sk[me]); voted=1; bcast(me,&v); }
    else { int isP = m.type==2; uint8_t *seen = isP?seenP:seenS; if (seen[m.voter]) continue;
      if (!isP && memcmp(m.dig,sdig,48)) continue;
      if (crypto_sign_verify_detached(m.sig,m.dig,48,pk[m.voter])) continue; seen[m.voter]=1;
      if (isP){ if (!cntP) memcpy(pdig,m.dig,48); else if (memcmp(pdig,m.dig,48)) continue; }
      if ((isP ? ++cntP : ++cntS) == q){ done=1; tres[slot*n+me] = now() - atomic_load(&T0); kind[slot*n+me] = isP ? 1 : 2; atomic_fetch_add(&resolved,1); } } } }
static int cmpd(const void*a,const void*b){ double d=*(double*)a-*(double*)b; return d<0?-1:d>0; }
int main(int argc,char**argv){ n=atoi(argv[1]); SLOTS=atoi(argv[2]); DSKIP=atof(argv[3])*1000; CR=atoi(argv[4]); q=(8*n+9)/10; sodium_init();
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
  double *a=malloc(sizeof(double)*SLOTS*n), *b=malloc(sizeof(double)*SLOTS*n); int na=0, nb=0, miss=0, spurious=0;
  for (int s=0;s<SLOTS;s++) for (int i=0;i<n;i++){ if (i==CR) continue; int K=kind[s*n+i]; if (!K){ miss++; continue; }
    if (s%n==CR) { if (K==2) b[nb++]=tres[s*n+i]; } else { if (K==1) a[na++]=tres[s*n+i]; else spurious++; } }
  qsort(a,na,sizeof(double),cmpd); qsort(b,nb,sizeof(double),cmpd);
  printf("skipproto n=%d q=%d crashed=%d dskip=%.0fus: live-leader certs %d (p50 %.0f p99 %.0f us), crashed-leader skip certs %d (p50 %.0f p99 %.0f us), spurious skips %d, missing %d, conflicts %d\n",
    n,q,CR,DSKIP,na,a[na/2],a[(int)(na*.99)],nb,nb?b[nb/2]:0,nb?b[(int)(nb*.99)]:0,spurious,miss,conflicts);
  return 0; }
