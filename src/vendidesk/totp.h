/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 *
 * Time-based one-time codes (RFC 6238: HMAC-SHA1, 6 digits, 30-second steps),
 * the codes shown by Microsoft Authenticator, Google Authenticator and others.
 */

#ifndef VENDIDESK_TOTP_H_
#define VENDIDESK_TOTP_H_

#include <cstdint>
#include <optional>
#include <string>

namespace vendidesk::totp {

constexpr int kDigits = 6;
constexpr int64_t kPeriod = 30;
constexpr int kAllowedDrift = 1;  // accept the previous and next 30-second step

// 160 random bits, as Base32 text for the authenticator app. Empty on failure.
std::string GenerateSecret();
std::optional<std::string> Base32Decode(const std::string& text);
// Code for one time step from raw secret bytes. Empty on failure.
std::string CodeAt(const std::string& secret_bytes, int64_t step, int digits = kDigits);
// The time step the code matches within the allowed drift, if any.
std::optional<int64_t> Match(const std::string& base32_secret, const std::string& code,
                             int64_t unix_time);
// otpauth:// address an authenticator app can import (also used for the QR code).
std::string ProvisioningUri(const std::string& issuer, const std::string& account,
                            const std::string& base32_secret);

}  // namespace vendidesk::totp

#endif  // VENDIDESK_TOTP_H_
