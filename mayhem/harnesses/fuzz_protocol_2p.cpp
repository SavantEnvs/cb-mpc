// Two-party protocols (ECDSA / EdDSA / Schnorr 2P: dkg, refresh, sign) with the fuzzer playing the
// malicious peer, through the public C++ API (include/cbmpc/api/{ecdsa,eddsa,schnorr}_2p.h).
// The caller-supplied transport (include/cbmpc/core/job.h data_transport_i) is the untrusted surface:
// every receive() returns the next length-prefixed chunk of the input ([u16 len][bytes]...), and fails
// once the input is exhausted, which ends the protocol with an error. send() discards.
// Byte 0: bits 0-1 scheme (0 ECDSA, 1 EdDSA, 2/3 Schnorr), bit 2 our role (p1/p2), bits 3-4 op
// (0 dkg, 1 refresh, 2/3 sign). refresh/sign use upstream's vector key blob for our role.
// ECDSA dkg always runs as p2: as p1 it generates a Paillier key (~0.5 s) before the first message.
// The protocols draw fresh randomness from OpenSSL's RAND_bytes on every run (there is no seed hook in
// the public API), so a replayed input can take a different path once it reaches a commitment check.
#include <cbmpc/api/ecdsa_2p.h>
#include <cbmpc/api/eddsa_2p.h>
#include <cbmpc/api/schnorr_2p.h>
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  const int scheme = data[0] & 3;
  int role = (data[0] >> 2) & 1;
  const int op = (data[0] >> 3) & 3;
  if (scheme == 0 && op == 0) role = 1;
  fuzz_transport_t tr(fuzz::reader_t{data + 1, size - 1});
  const api::job_2p_t job{role ? api::party_2p_t::p2 : api::party_2p_t::p1, "p1", "p2", tr};
  const std::string who = role ? "p2" : "p1";
  static const uint8_t hash[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                   17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
  const mem_t msg(hash, 32);
  buf_t out, sid;
  switch (scheme) {
    case 0: {
      mem_t blob = fuzz::v("ecdsa_2p.blob." + who);
      if (op == 0) api::ecdsa_2p::dkg(job, api::curve_id::secp256k1, out);
      else if (op == 1) api::ecdsa_2p::refresh(job, blob, out);
      else api::ecdsa_2p::sign(job, blob, msg, sid, out);
      break;
    }
    case 1: {
      mem_t blob = fuzz::v("eddsa_2p.blob." + who);
      if (op == 0) api::eddsa_2p::dkg(job, api::curve_id::ed25519, out);
      else if (op == 1) api::eddsa_2p::refresh(job, blob, out);
      else api::eddsa_2p::sign(job, blob, msg, out);
      break;
    }
    default: {
      mem_t blob = fuzz::v("schnorr_2p.blob." + who);
      if (op == 0) api::schnorr_2p::dkg(job, api::curve_id::secp256k1, out);
      else if (op == 1) api::schnorr_2p::refresh(job, blob, out);
      else api::schnorr_2p::sign(job, blob, msg, out);
      break;
    }
  }
  return 0;
}
