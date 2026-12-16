// Multi-party protocols (ECDSA / EdDSA / Schnorr MP and TDH2: additive and 2-of-3 access-structure DKG,
// refresh and sign) with the fuzzer playing the two other parties, through the public C++ API
// (include/cbmpc/api/{ecdsa,eddsa,schnorr}_mp.h, tdh2.h). The caller-supplied transport
// (include/cbmpc/core/job.h data_transport_i) is the untrusted surface: every receive()/receive_all()
// element is the next length-prefixed chunk of the input ([u16 len][bytes]...); an exhausted input fails
// the receive and ends the protocol with an error. send() discards.
// Byte 0: bits 0-1 scheme (0 ECDSA, 1 EdDSA, 2 Schnorr, 3 TDH2), bits 2-3 our party index (3 -> 2),
// bit 4 access-structure mode (2-of-3 threshold over p0,p1,p2, quorum p0,p1) vs additive, bits 5-6 op
// (0 dkg, 1 refresh, 2/3 sign; TDH2 has only dkg). refresh/sign use upstream's vector key blob for
// our party. Randomness comes from OpenSSL's RAND_bytes (no seed hook in the public API).
#include <cbmpc/api/ecdsa_mp.h>
#include <cbmpc/api/eddsa_mp.h>
#include <cbmpc/api/schnorr_mp.h>
#include <cbmpc/api/tdh2.h>
#include <cbmpc/core/job.h>

#include "fuzz_common.h"

using namespace coinbase;
using coinbase::api::party_idx_t;

namespace {
class fuzz_transport_t : public api::data_transport_i {
 public:
  explicit fuzz_transport_t(fuzz::reader_t r) : r_(r) {}
  error_t send(party_idx_t, mem_t) override { return SUCCESS; }
  error_t receive(party_idx_t, buf_t& msg) override {
    if (r_.n == 0) return E_GENERAL;
    msg = buf_t(r_.chunk());
    return SUCCESS;
  }
  error_t receive_all(const std::vector<party_idx_t>& senders, std::vector<buf_t>& msgs) override {
    msgs.clear();
    for (party_idx_t s : senders) {
      buf_t b;
      if (error_t rv = receive(s, b)) return rv;
      msgs.push_back(b);
    }
    return SUCCESS;
  }

 private:
  fuzz::reader_t r_;
};
}  // namespace

#define MP_OPS(NS, CURVE)                                                                          \
  do {                                                                                             \
    namespace S = coinbase::api::NS;                                                               \
    if (op == 0) {                                                                                 \
      if (ac) S::dkg_ac(job, CURVE, sid, kAc, kQuorum, out);                                       \
      else S::dkg_additive(job, CURVE, out, sid);                                                  \
    } else if (op == 1) {                                                                          \
      if (ac) S::refresh_ac(job, sid, blob, kAc, kQuorum, out);                                    \
      else S::refresh_additive(job, sid, blob, out);                                               \
    } else {                                                                                       \
      if (ac) S::sign_ac(job, blob, kAc, msg, 0, out);                                             \
      else S::sign_additive(job, blob, msg, 0, out);                                               \
    }                                                                                              \
  } while (0)

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  static const api::access_structure_t kAc = api::access_structure_t::Threshold(
      2, {api::access_structure_t::leaf("p0"), api::access_structure_t::leaf("p1"), api::access_structure_t::leaf("p2")});
  static const std::vector<std::string_view> kQuorum = {"p0", "p1"};
  static const char* const kSchemes[] = {"ecdsa", "eddsa", "schnorr"};
  const int scheme = data[0] & 3;
  int self = (data[0] >> 2) & 3;
  if (self == 3) self = 2;
  const bool ac = data[0] & 0x10;
  const int op = (data[0] >> 5) & 3;
  fuzz_transport_t tr(fuzz::reader_t{data + 1, size - 1});
  const api::job_mp_t job{self, {"p0", "p1", "p2"}, tr};
  static const uint8_t hash[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                   17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
  const mem_t msg(hash, 32);
  buf_t out, sid;
  if (scheme == 3) {
    buf_t pk, priv;
    std::vector<buf_t> pubs;
    if (ac) api::tdh2::dkg_ac(job, api::curve_id::secp256k1, sid, kAc, kQuorum, pk, pubs, priv);
    else api::tdh2::dkg_additive(job, api::curve_id::secp256k1, pk, pubs, priv, sid);
    return 0;
  }
  const mem_t blob = fuzz::v(std::string(kSchemes[scheme]) + "_mp." + (ac ? "ac" : "additive") + ".blob.p" +
                             std::to_string(self));
  switch (scheme) {
    case 0: MP_OPS(ecdsa_mp, api::curve_id::secp256k1); break;
    case 1: MP_OPS(eddsa_mp, api::curve_id::ed25519); break;
    default: MP_OPS(schnorr_mp, api::curve_id::secp256k1); break;
  }
  return 0;
}
