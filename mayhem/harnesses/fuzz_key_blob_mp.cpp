// Multi-party key-blob parsers (ECDSA / EdDSA / Schnorr MP, additive and access-structure blobs) through the public C++ API
// (include/cbmpc/api/{ecdsa,eddsa,schnorr}_mp.h): every function that takes only a key blob.
// Input: byte 0 % 3 picks the scheme; byte 0 bit 6 picks the additive or ac vector blob, bit 7 feeds the rest to attach_private_scalar as a
// scalar-detached blob (with the scalar/share detached from upstream's vector blob) instead of to the
// blob getters/detach.
#include <cbmpc/api/ecdsa_mp.h>
#include <cbmpc/api/eddsa_mp.h>
#include <cbmpc/api/schnorr_mp.h>

#include "fuzz_common.h"

using namespace coinbase;


#define BLOB_OPS(NS, VEC, EXTRA)                                                    \
  do {                                                                              \
    namespace S = coinbase::api::NS;                                                \
    if (attach) {                                                                   \
      buf_t d, sc, share, out;                                                      \
      if (S::get_public_share_compressed(fuzz::v(VEC), share)) abort();             \
      if (S::detach_private_scalar(fuzz::v(VEC), d, sc)) abort();                   \
      S::attach_private_scalar(blob, sc, share, out);                               \
      break;                                                                        \
    }                                                                               \
    buf_t pub, share, d, sc, out;                                                   \
    S::get_public_key_compressed(blob, pub);                                        \
    EXTRA;                                                                          \
    S::get_public_share_compressed(blob, share);                                    \
    if (S::detach_private_scalar(blob, d, sc) == SUCCESS)                           \
      S::attach_private_scalar(d, sc, share, out);                                  \
  } while (0)

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  const bool attach = data[0] & 0x80;
  const bool ac_vec = data[0] & 0x40;
  mem_t blob = fuzz::m(data + 1, size - 1);
  switch ((data[0] & 0x3f) % 3) {
    case 0:
      BLOB_OPS(ecdsa_mp, ac_vec ? "ecdsa_mp.ac.blob.p1" : "ecdsa_mp.additive.blob.p1", (void)0);
      break;
    case 1:
      BLOB_OPS(eddsa_mp, ac_vec ? "eddsa_mp.ac.blob.p1" : "eddsa_mp.additive.blob.p1", (void)0);
      break;
    case 2: {
      buf_t x;
      BLOB_OPS(schnorr_mp, ac_vec ? "schnorr_mp.ac.blob.p1" : "schnorr_mp.additive.blob.p1", coinbase::api::schnorr_mp::extract_public_key_xonly(blob, x));
      break;
    }
  }
  return 0;
}
