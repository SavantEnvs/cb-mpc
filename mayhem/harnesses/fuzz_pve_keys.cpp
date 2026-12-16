// PVE base-PKE key blobs (encryption / decryption keys) through the public C++ API
// (include/cbmpc/api/pve_base_pke.h): ek/dk blob parsing, RSA modulus and ECIES point import.
// Input: byte 0 % 4 picks the operation, the rest is the untrusted key material:
//   0 base_pke_ecies_p256_ek_from_oct(rest) then encrypt + verify with the resulting ek
//   1 base_pke_rsa_ek_from_modulus(rest)    then encrypt + verify with the resulting ek
//   2 encrypt + verify with ek = rest
//   3 decrypt upstream's vector ciphertext with dk = rest (bit 2 of byte 0: ECIES or RSA vector)
#include <cbmpc/api/pve_base_pke.h>

#include "fuzz_common.h"

using namespace coinbase;
namespace pve = coinbase::api::pve;

static const std::string kPveLabel = "compat-pve";

static void enc_verify(mem_t ek) {
  const auto curve = api::curve_id::secp256k1;
  static const std::string label_str = "compat-pve";
  const mem_t label = mem_t::from_string(label_str);
  buf_t ct;
  if (pve::encrypt(curve, ek, label, fuzz::v("pve.x"), ct)) return;
  buf_t Q;
  if (pve::get_public_key_compressed(ct, Q)) return;
  pve::verify(curve, ek, ct, Q, label);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  mem_t rest = fuzz::m(data + 1, size - 1);
  buf_t ek;
  switch (data[0] & 3) {
    case 0:
      if (pve::base_pke_ecies_p256_ek_from_oct(rest, ek) == SUCCESS) enc_verify(ek);
      break;
    case 1:
      if (pve::base_pke_rsa_ek_from_modulus(rest, ek) == SUCCESS) enc_verify(ek);
      break;
    case 2:
      enc_verify(rest);
      break;
    case 3: {
      const std::string kind = (data[0] & 4) ? "rsa" : "ecies";
      buf_t x;
      pve::decrypt(api::curve_id::secp256k1, rest, fuzz::v("pve." + kind + ".ek"), fuzz::v("pve." + kind + ".ct"),
                   mem_t::from_string(kPveLabel), x);
      break;
    }
  }
  return 0;
}
