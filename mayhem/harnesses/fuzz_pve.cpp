// PVE (publicly verifiable encryption, single value) ciphertext parser + verifier + decryptor,
// through the public C API (include/cbmpc/c_api/pve_base_pke.h).
// Input: byte 0 selects the built-in base PKE key pair from upstream's vectors (even = ECIES-P256,
// odd = RSA); the rest is the untrusted PVE ciphertext.
#include <cbmpc/c_api/pve_base_pke.h>

#include "fuzz_common.h"

static cmem_t c(coinbase::mem_t x) { return cmem_t{const_cast<uint8_t*>(x.data), x.size}; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  const std::string kind = (data[0] & 1) ? "rsa" : "ecies";
  coinbase::mem_t ek = fuzz::v("pve." + kind + ".ek"), dk = fuzz::v("pve." + kind + ".dk");
  cmem_t ct = c(fuzz::m(data + 1, size - 1));
  const cbmpc_curve_id_t curve = CBMPC_CURVE_SECP256K1;

  cmem_t Q{nullptr, 0}, label{nullptr, 0};
  cbmpc_pve_get_Q(ct, &Q);
  cbmpc_pve_get_Label(ct, &label);
  cbmpc_pve_verify(nullptr, curve, c(ek), ct, Q, label);
  cmem_t x{nullptr, 0};
  cbmpc_pve_decrypt(nullptr, curve, c(dk), c(ek), ct, label, &x);
  cbmpc_cmem_free(x);
  cbmpc_cmem_free(Q);
  cbmpc_cmem_free(label);
  return 0;
}
