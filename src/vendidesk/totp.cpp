/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 */

#include "totp.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <array>

namespace vendidesk::totp {
namespace {
constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

std::string Base32Encode(const unsigned char* data, size_t size) {
  std::string out;
  uint32_t buffer = 0;
  int bits = 0;
  for (size_t i = 0; i < size; ++i) {
    buffer = (buffer << 8) | data[i];
    bits += 8;
    while (bits >= 5) {
      out += kAlphabet[(buffer >> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += kAlphabet[(buffer << (5 - bits)) & 31];
  return out;
}

std::string UriEscape(const std::string& text) {
  static const char hex[] = "0123456789ABCDEF";
  std::string out;
  for (unsigned char c : text) {
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
        c == '-' || c == '.' || c == '_' || c == '~') {
      out += static_cast<char>(c);
    } else {
      out += '%';
      out += hex[c >> 4];
      out += hex[c & 15];
    }
  }
  return out;
}
}  // namespace

std::string GenerateSecret() {
  std::array<unsigned char, 20> bytes{};
  if (RAND_priv_bytes(bytes.data(), bytes.size()) != 1) return {};
  auto secret = Base32Encode(bytes.data(), bytes.size());
  OPENSSL_cleanse(bytes.data(), bytes.size());
  return secret;
}

std::optional<std::string> Base32Decode(const std::string& text) {
  std::string out;
  uint32_t buffer = 0;
  int bits = 0;
  for (char raw : text) {
    if (raw == ' ' || raw == '-' || raw == '=') continue;
    char c = raw >= 'a' && raw <= 'z' ? static_cast<char>(raw - 'a' + 'A') : raw;
    int value;
    if (c >= 'A' && c <= 'Z') value = c - 'A';
    else if (c >= '2' && c <= '7') value = c - '2' + 26;
    else return std::nullopt;
    buffer = (buffer << 5) | static_cast<uint32_t>(value);
    bits += 5;
    if (bits >= 8) {
      out += static_cast<char>((buffer >> (bits - 8)) & 0xFF);
      bits -= 8;
    }
  }
  if (out.size() < 10) return std::nullopt;  // under 80 bits is not a real secret
  return out;
}

std::string CodeAt(const std::string& secret_bytes, int64_t step, int digits) {
  if (step < 0 || digits < 6 || digits > 8) return {};
  unsigned char message[8];
  uint64_t counter = static_cast<uint64_t>(step);
  for (int i = 7; i >= 0; --i) {
    message[i] = static_cast<unsigned char>(counter & 0xFF);
    counter >>= 8;
  }
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int length = 0;
  if (!HMAC(EVP_sha1(), secret_bytes.data(), static_cast<int>(secret_bytes.size()),
            message, sizeof(message), digest, &length) || length < 20)
    return {};
  const int offset = digest[length - 1] & 0x0F;
  const uint32_t binary = ((digest[offset] & 0x7F) << 24) | (digest[offset + 1] << 16) |
                          (digest[offset + 2] << 8) | digest[offset + 3];
  uint32_t modulo = 1;
  for (int i = 0; i < digits; ++i) modulo *= 10;
  std::string code = std::to_string(binary % modulo);
  OPENSSL_cleanse(digest, sizeof(digest));
  return std::string(static_cast<size_t>(digits) - code.size(), '0') + code;
}

std::optional<int64_t> Match(const std::string& base32_secret, const std::string& code,
                             int64_t unix_time) {
  if (code.size() != static_cast<size_t>(kDigits) ||
      code.find_first_not_of("0123456789") != std::string::npos || unix_time < 0)
    return std::nullopt;
  auto secret = Base32Decode(base32_secret);
  if (!secret) return std::nullopt;
  const int64_t now = unix_time / kPeriod;
  std::optional<int64_t> matched;
  // Check every allowed step, so the time taken does not depend on which matched.
  for (int64_t step = now - kAllowedDrift; step <= now + kAllowedDrift; ++step) {
    const auto expected = CodeAt(*secret, step);
    if (expected.size() == code.size() &&
        CRYPTO_memcmp(expected.data(), code.data(), code.size()) == 0 && !matched)
      matched = step;
  }
  OPENSSL_cleanse(secret->data(), secret->size());
  return matched;
}

std::string ProvisioningUri(const std::string& issuer, const std::string& account,
                            const std::string& base32_secret) {
  return "otpauth://totp/" + UriEscape(issuer) + ":" + UriEscape(account) +
         "?secret=" + base32_secret + "&issuer=" + UriEscape(issuer) +
         "&algorithm=SHA1&digits=" + std::to_string(kDigits) +
         "&period=" + std::to_string(kPeriod);
}

}  // namespace vendidesk::totp
