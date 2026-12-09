//BENASSI 02-2026
#include <stdint.h>
#include <stddef.h>
#include "math.h"

uint64_t __udivdi3(uint64_t a, uint64_t b) {
  return udiv64_slow(a, b, NULL);
}

uint64_t __umoddi3(uint64_t a, uint64_t b) {
  uint64_t r = 0;
  (void)udiv64_slow(a, b, &r);
  return r;
}

uint64_t __udivmoddi4(uint64_t a, uint64_t b, uint64_t *rem) {
  return udiv64_slow(a, b, rem);
}

static uint64_t uabs64_i64(int64_t x) {
  return (x < 0) ? (uint64_t)(-x) : (uint64_t)x;
}

int64_t __divdi3(int64_t a, int64_t b) {
  int neg = 0;
  uint64_t ua = uabs64_i64(a);
  uint64_t ub = uabs64_i64(b);
  if (a < 0) neg ^= 1;
  if (b < 0) neg ^= 1;

  uint64_t q = udiv64_slow(ua, ub, NULL);
  int64_t  sq = (int64_t)q;
  return neg ? -sq : sq;
}

int64_t __moddi3(int64_t a, int64_t b) {
  int neg = (a < 0);
  uint64_t ua = uabs64_i64(a);
  uint64_t ub = uabs64_i64(b);

  uint64_t r = 0;
  (void)udiv64_slow(ua, ub, &r);
  int64_t sr = (int64_t)r;
  return neg ? -sr : sr;
}

int64_t __divmoddi4(int64_t a, int64_t b, int64_t *rem) {
  int neg_q = 0;
  int neg_r = (a < 0);

  uint64_t ua = uabs64_i64(a);
  uint64_t ub = uabs64_i64(b);

  if (a < 0) neg_q ^= 1;
  if (b < 0) neg_q ^= 1;

  uint64_t r = 0;
  uint64_t q = udiv64_slow(ua, ub, &r);

  if (rem) {
    int64_t sr = (int64_t)r;
    *rem = neg_r ? -sr : sr;
  }

  int64_t sq = (int64_t)q;
  return neg_q ? -sq : sq;
}