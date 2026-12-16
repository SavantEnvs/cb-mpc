// HD keyset blob parsers (ECDSA-2P / EdDSA-2P BIP32-style keysets) through the public C++ API
// (include/cbmpc/api/hd_keyset_{ecdsa,eddsa}_2p.h). Input: byte 0 bit0 picks the scheme; the rest
// is the untrusted keyset blob.
#include <cbmpc/api/hd_keyset_ecdsa_2p.h>
#include <cbmpc/api/hd_keyset_eddsa_2p.h>

#include "fuzz_common.h"

using namespace coinbase;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  mem_t blob = fuzz::m(data + 1, size - 1);
  buf_t Q;
  if (data[0] & 1)
    coinbase::api::hd_keyset_eddsa_2p::extract_root_public_key_compressed(blob, Q);
  else
    coinbase::api::hd_keyset_ecdsa_2p::extract_root_public_key_compressed(blob, Q);
  return 0;
}
