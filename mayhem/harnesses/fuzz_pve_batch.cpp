// Batch PVE (single recipient) ciphertext parser + verifier + decryptor, through the public C API
// (include/cbmpc/c_api/pve_batch_single_recipient.h). Input: the untrusted batch ciphertext; the
// recipient key pair is upstream's ECIES-P256 vector key (as in tests/unit/api/test_compat_v0_2_2.cpp).
#include <cbmpc/c_api/pve_batch_single_recipient.h>

#include "fuzz_common.h"

static cmem_t c(coinbase::mem_t x) { return cmem_t{const_cast<uint8_t*>(x.data), x.size}; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  coinbase::mem_t ek = fuzz::v("pve.ecies.ek"), dk = fuzz::v("pve.ecies.dk");
  cmem_t ct = c(fuzz::m(data, size));
  const cbmpc_curve_id_t curve = CBMPC_CURVE_SECP256K1;

  int count = 0;
  cbmpc_pve_batch_get_count(ct, &count);
  cmems_t Qs{0, nullptr, nullptr};
  cbmpc_pve_batch_get_Qs(ct, &Qs);
  cmem_t label{nullptr, 0};
  cbmpc_pve_batch_get_Label(ct, &label);
  cbmpc_pve_batch_verify(nullptr, curve, c(ek), ct, Qs, label);
  cmems_t xs{0, nullptr, nullptr};
  cbmpc_pve_batch_decrypt(nullptr, curve, c(dk), c(ek), ct, label, &xs);
  cbmpc_cmems_free(xs);
  cbmpc_cmems_free(Qs);
  cbmpc_cmem_free(label);
  return 0;
}
