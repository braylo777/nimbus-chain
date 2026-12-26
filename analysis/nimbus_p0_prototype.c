#define _GNU_SOURCE
/* NIMBUS fast-path prototype P0 (loopback). n validator threads, each with its own UDP socket. Per slot the leader
   builds a 154-byte header (0x02 || t || j || root || prev || acc), signs H(header) and sends the proposal to all.
   Each validator verifies the leader signature and the header domain byte, signs a vote on H(header), and sends it
   to all n. Each validator collects votes, verifies every signature, and records its certificate time when
   q = ceil(0.8 n) valid votes for the same header are held. Safety check: every validator certifies the same digest. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#define _GNU_SOURCE
#include <sched.h>
#include <pthread.h>
#include <stdatomic.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/sha.h>
#include <math.h>
#include <fcntl.h>
int sodium_init(void);
int crypto_sign_keypair(unsigned char *pk, unsigned char *sk);
int crypto_sign_detached(unsigned char *sig, unsigned long long *siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk);
int crypto_sign_verify_detached(const unsigned char *sig, const unsigned char *m, unsigned long long mlen, const unsigned char *pk);
#define MAXN 16
static int n, q, SLOTS, BASE = 41000;
static unsigned char pk[MAXN][32], sk[MAXN][64];
static int sock[MAXN]; static struct sockaddr_in addr[MAXN];
static _Atomic int certified; static _Atomic long cur_slot = -1;
static double t0; static double *tc; static unsigned char certd[MAXN][48]; static _Atomic int unsafe; static double acc_crypto[16], acc_prop[16], acc_lastvote[16]; static long acc_n[16]; static _Atomic long certslot[MAXN] = {-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1};
static double now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1e6 + t.tv_nsec/1e3; }
static void H384(const unsigned char *in, size_t len, unsigned char *out){ SHA512_CTX c; SHA384_Init(&c); SHA384_Update(&c,in,len); SHA384_Final(out,&c); }
typedef struct { uint8_t type, voter; uint16_t pad; uint32_t slot; double due; unsigned char hdr[154]; unsigned char sig[64]; } Msg;
static double OW = 0, SIG = 0.3; static __thread unsigned long long rs;
static double gauss(void){ rs ^= rs<<13; rs ^= rs>>7; rs ^= rs<<17; double u1=((rs>>11)+1)*(1.0/9007199254740993.0); rs ^= rs<<13; rs ^= rs>>7; rs ^= rs<<17; double u2=((rs>>11)+1)*(1.0/9007199254740993.0); return sqrt(-2*log(u1))*cos(6.283185307179586*u2); }
static double delay(void){ return OW > 0 ? OW*exp(SIG*gauss()) : 0; }
static void bcast(int from, Msg *m){ double t=now(); for (int i=0;i<n;i++){ m->due = t + delay()*1000.0; sendto(sock[from], m, sizeof *m, 0, (void*)&addr[i], sizeof addr[i]); } }
static int PIN = 0;
static void *validator(void *arg){ int me = (int)(intptr_t)arg;
  if (PIN){ cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(1 + me % 3, &cs); pthread_setaffinity_np(pthread_self(), sizeof cs, &cs); } Msg m; unsigned char dig[48], mydig[48]; int votes = 0, have = 0; long slot = -1;
  uint8_t seen[MAXN]; double crypto = 0, pstart = 0, lastv = 0; rs = 0x9E3779B97F4A7C15ULL ^ (me*7919+1); static __thread Msg pend[4096]; int np = 0;
  for (;;){
    Msg in; while (recv(sock[me], &in, sizeof in, MSG_DONTWAIT) == sizeof in){ if (in.slot == 0xFFFFFFFF) return NULL; pend[np++] = in; }
    int bi=-1; double tn=now(); for (int i=0;i<np;i++) if (pend[i].due <= tn && (bi<0 || pend[i].due < pend[bi].due)) bi=i;
    if (bi < 0) continue; m = pend[bi]; pend[bi] = pend[--np];
    if ((long)m.slot < slot) continue;   /* stale message from an earlier slot */
    if ((long)m.slot > slot){ slot = m.slot; votes = 0; have = 0; memset(seen,0,sizeof seen); crypto = 0; }
    double cstart = now();
    if (m.type == 1){ /* proposal */ pstart = cstart - t0;
      if (m.hdr[0] != 0x02) continue; H384(m.hdr, 154, dig);
      if (crypto_sign_verify_detached(m.sig, dig, 48, pk[m.voter])) continue;
      memcpy(mydig, dig, 48); have = 1; Msg v = m; v.type = 2; v.voter = me; crypto_sign_detached(v.sig, NULL, dig, 48, sk[me]); crypto += now() - cstart; bcast(me, &v);
    } else if (m.type == 2 && !seen[m.voter]){
      H384(m.hdr, 154, dig); if (have && memcmp(dig, mydig, 48)) continue;
      if (crypto_sign_verify_detached(m.sig, dig, 48, pk[m.voter])) continue;
      seen[m.voter] = 1; crypto += now() - cstart; lastv = cstart - t0;
      if (++votes == q){ tc[(size_t)slot*n + me] = now() - t0; memcpy(certd[me], dig, 48); atomic_store(&certslot[me], slot); acc_crypto[me] += crypto; acc_prop[me] += pstart; acc_lastvote[me] += lastv; acc_n[me]++; atomic_fetch_add(&certified, 1); }
    } } }
static int cmpd(const void*a,const void*b){ double d=*(double*)a-*(double*)b; return d<0?-1:d>0; }
int main(int argc, char **argv){ n = atoi(argv[1]); SLOTS = atoi(argv[2]); if (argc > 3) OW = atof(argv[3]); if (argc > 4) PIN = atoi(argv[4]); rs = 12345;
  if (PIN){ cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(0, &cs); pthread_setaffinity_np(pthread_self(), sizeof cs, &cs); } q = (8*n + 9)/10; sodium_init();
  tc = calloc((size_t)SLOTS*n, sizeof(double)); unsigned char prev[48] = {0};
  for (int i=0;i<n;i++){ crypto_sign_keypair(pk[i], sk[i]); sock[i] = socket(AF_INET, SOCK_DGRAM, 0);
    addr[i] = (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = htons(BASE+i), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    bind(sock[i], (void*)&addr[i], sizeof addr[i]); int sz = 1<<20; setsockopt(sock[i], SOL_SOCKET, SO_RCVBUF, &sz, sizeof sz); }
  pthread_t th[MAXN]; for (int i=0;i<n;i++) pthread_create(&th[i], NULL, validator, (void*)(intptr_t)i);
  struct timespec ts = {0, 20000000}; nanosleep(&ts, NULL);
  for (int s=0;s<SLOTS;s++){ int L = s % n; Msg m = {0}; m.type = 1; m.voter = L; m.slot = s;
    m.hdr[0] = 0x02; memcpy(m.hdr+1, &s, 4); m.hdr[9] = 0; for (int b=10;b<58;b++) m.hdr[b] = (unsigned char)(rand()); memcpy(m.hdr+58, prev, 48);
    unsigned char dig[48]; H384(m.hdr, 154, dig); crypto_sign_detached(m.sig, NULL, dig, 48, sk[L]);
    atomic_store(&certified, 0); t0 = now(); bcast(L, &m);
    double dl = now() + 50000; while (atomic_load(&certified) < n && now() < dl){ struct timespec z={0,20000}; nanosleep(&z,NULL); }
    int ref=-1; for (int i=0;i<n;i++) if (atomic_load(&certslot[i])==s){ if (ref<0) ref=i; else if (memcmp(certd[i], certd[ref], 48)) atomic_fetch_add(&unsafe, 1); }
    memcpy(prev, dig, 48); }
  Msg stop = {0}; stop.slot = 0xFFFFFFFF; for (int i=0;i<n;i++) sendto(sock[0], &stop, sizeof stop, 0, (void*)&addr[i], sizeof addr[i]);
  size_t N = (size_t)SLOTS*n; qsort(tc, N, sizeof(double), cmpd); size_t z = 0; while (z < N && tc[z] == 0) z++;
  printf("proto pin=%d ow=%.3fms n=%d q=%d slots=%d certificates=%zu missing=%zu conflicts=%d  t_cert p50 %.1f us p90 %.1f us p99 %.1f us max %.1f us\n",
    PIN, OW, n, q, SLOTS, N - z, z, unsafe, tc[z + (N-z)/2], tc[z + (size_t)((N-z)*.9)], tc[z + (size_t)((N-z)*.99)], tc[N-1]);
  double c=0,p=0,l=0; long k=0; for (int i=0;i<n;i++){ c+=acc_crypto[i]; p+=acc_prop[i]; l+=acc_lastvote[i]; k+=acc_n[i]; }
  printf("  per certificate (mean): crypto busy %.1f us, proposal processed at %.1f us, q-th vote dequeued at %.1f us\n", c/k, p/k, l/k);
  return 0; }
