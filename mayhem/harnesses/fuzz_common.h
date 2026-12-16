// Shared helpers for the cb-mpc fuzz harnesses.
// Fixed keys come from upstream's own compatibility vectors
// (tests/unit/api/compat_v0_2_2.vectors, `<name> <hex>` lines), embedded at compile time.
// They are parsed once and never modified afterwards, so no state carries between inputs.
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include <vector>

#include <cbmpc/core/buf.h>
#include <cbmpc/core/error.h>

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wc23-extensions"
#endif
static const char kFuzzVectorsText[] = {
#embed "../../tests/unit/api/compat_v0_2_2.vectors"
    , '\0'};
#if defined(__clang__)
#pragma clang diagnostic pop
#endif

namespace fuzz {

inline int hexval(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

inline const std::map<std::string, std::vector<uint8_t>>& vectors() {
  static const std::map<std::string, std::vector<uint8_t>> m = [] {
    std::map<std::string, std::vector<uint8_t>> out;
    std::string text(kFuzzVectorsText);
    size_t pos = 0;
    while (pos < text.size()) {
      size_t end = text.find('\n', pos);
      if (end == std::string::npos) end = text.size();
      std::string line = text.substr(pos, end - pos);
      pos = end + 1;
      if (line.empty() || line[0] == '#') continue;
      size_t sp = line.find(' ');
      if (sp == std::string::npos) abort();
      std::vector<uint8_t> v;
      for (size_t i = sp + 1; i + 1 < line.size(); i += 2) v.push_back(uint8_t(hexval(line[i]) << 4 | hexval(line[i + 1])));
      out.emplace(line.substr(0, sp), v);
    }
    return out;
  }();
  return m;
}

inline coinbase::mem_t v(const std::string& name) {
  auto it = vectors().find(name);
  if (it == vectors().end()) {
    fprintf(stderr, "missing vector %s\n", name.c_str());
    abort();
  }
  return coinbase::mem_t(it->second.data(), int(it->second.size()));
}

inline coinbase::mem_t m(const uint8_t* p, size_t n) { return coinbase::mem_t(p, int(n)); }

// Splits the input into length-prefixed chunks: [u16 little-endian len][bytes]...; the last chunk takes
// whatever remains when the length runs past the end.
struct reader_t {
  const uint8_t* p;
  size_t n;
  coinbase::mem_t chunk() {
    if (n < 2) {
      coinbase::mem_t r(p, int(n));
      p += n;
      n = 0;
      return r;
    }
    size_t len = size_t(p[0]) | size_t(p[1]) << 8;
    p += 2;
    n -= 2;
    if (len > n) len = n;
    coinbase::mem_t r(p, int(len));
    p += len;
    n -= len;
    return r;
  }
  coinbase::mem_t rest() {
    coinbase::mem_t r(p, int(n));
    p += n;
    n = 0;
    return r;
  }
};

}  // namespace fuzz
