// Access-structure PVE ciphertext parser, verifier, partial decryption and combine, through the public
// C++ API (include/cbmpc/api/pve_batch_ac.h). Fixed 2-of-3 threshold over leaves p0,p1,p2 with
// upstream's vector keys (as in tests/unit/api/test_compat_v0_2_2.cpp).
// Input: byte 0 bit0 clear: rest = ciphertext (honest p0 + p1 shares are combined);
//        byte 0 bit0 set:   [u16 len][forged partial-decryption share for leaf p1][rest = ciphertext].
#include <cbmpc/api/pve_batch_ac.h>

#include "fuzz_common.h"

using namespace coinbase;
namespace pve = coinbase::api::pve;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static const api::access_structure_t ac = api::access_structure_t::Threshold(
      2, {api::access_structure_t::leaf("p0"), api::access_structure_t::leaf("p1"), api::access_structure_t::leaf("p2")});
  const auto curve = api::curve_id::secp256k1;
  static const std::string label_str = "compat-pve";
  const mem_t label = mem_t::from_string(label_str);
  if (size < 1) return -1;
  fuzz::reader_t r{data + 1, size - 1};
  mem_t forged;
  if (data[0] & 1) forged = r.chunk();
  mem_t ct = r.rest();

  int count = 0;
  pve::get_ac_batch_count(ct, count);
  std::vector<buf_t> Qs;
  pve::get_public_keys_compressed_ac(ct, Qs);
  std::vector<mem_t> Qm(Qs.begin(), Qs.end());
  pve::leaf_keys_t pks;
  pks.emplace("p0", fuzz::v("pve.ac.ek.p0"));
  pks.emplace("p1", fuzz::v("pve.ac.ek.p1"));
  pks.emplace("p2", fuzz::v("pve.ac.ek.p2"));
  pve::verify_ac(curve, ac, pks, ct, Qm, label);

  buf_t s0, s1;
  if (pve::partial_decrypt_ac_attempt(curve, ac, ct, 0, "p0", fuzz::v("pve.ac.dk.p0"), label, s0)) return 0;
  pve::leaf_shares_t quorum;
  quorum.emplace("p0", mem_t(s0));
  if (data[0] & 1) {
    quorum.emplace("p1", forged);
  } else {
    if (pve::partial_decrypt_ac_attempt(curve, ac, ct, 0, "p1", fuzz::v("pve.ac.dk.p1"), label, s1)) return 0;
    quorum.emplace("p1", mem_t(s1));
  }
  std::vector<buf_t> xs;
  pve::combine_ac(curve, ac, ct, 0, label, quorum, xs);
  return 0;
}
