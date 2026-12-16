// TDH2 threshold decryption: ciphertext verify, partial decrypt, and additive / access-structure combine,
// through the public C++ API (include/cbmpc/api/tdh2.h). Keys are upstream's vector keys
// (tests/unit/api/compat_v0_2_2.vectors).
// Input: byte 0 bit0 = mode (additive / 2-of-3 ac); then [u16 len][ciphertext]
// [rest = optional forged partial decryption standing in for party p1's].
#include <cbmpc/api/tdh2.h>

#include "fuzz_common.h"

using namespace coinbase;
namespace tdh2 = coinbase::api::tdh2;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  static const api::access_structure_t ac = api::access_structure_t::Threshold(
      2, {api::access_structure_t::leaf("p0"), api::access_structure_t::leaf("p1"), api::access_structure_t::leaf("p2")});
  const bool additive = !(data[0] & 1);
  const std::string p = additive ? "tdh2.additive" : "tdh2.ac";
  static const std::string label_str = "compat-tdh2";
  const mem_t label = mem_t::from_string(label_str);
  fuzz::reader_t r{data + 1, size - 1};
  mem_t ct = r.chunk();
  mem_t forged = r.rest();

  mem_t pk = fuzz::v(p + ".public_key");
  std::vector<mem_t> pub_shares = {fuzz::v(p + ".public_share.p0"), fuzz::v(p + ".public_share.p1"),
                                   fuzz::v(p + ".public_share.p2")};
  tdh2::verify(pk, ct, label);

  const int n = additive ? 3 : 2;
  std::vector<buf_t> partials(n);
  for (int i = 0; i < n; i++) {
    if (i == 1 && forged.size > 0) {
      partials[i] = buf_t(forged);
      continue;
    }
    if (tdh2::partial_decrypt(fuzz::v(p + ".private_share.p" + std::to_string(i)), ct, label, partials[i])) return 0;
  }
  std::vector<mem_t> pm(partials.begin(), partials.end());
  buf_t out;
  if (additive) {
    tdh2::combine_additive(pk, pub_shares, label, pm, ct, out);
  } else {
    const std::vector<std::string_view> names = {"p0", "p1", "p2"}, quorum = {"p0", "p1"};
    tdh2::combine_ac(ac, pk, names, pub_shares, label, quorum, pm, ct, out);
  }
  return 0;
}
