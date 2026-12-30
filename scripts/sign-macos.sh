#!/usr/bin/env bash
#
# Sign and notarize a macOS binary in place. goreleaser runs this after every
# build, before archiving, so the checksums and the provenance cover the file
# people actually run. Same approach as ssh-sync-go.
#
# Usage: scripts/sign-macos.sh <os> <binary>
#
# Environment:
#   SIGNING_KEYCHAIN  keychain holding the Developer ID Application identity
#   APPLE_ID          Apple ID used for notarization
#   APPLE_PASSWORD    app-specific password for that Apple ID
#   APPLE_TEAM_ID     Apple Developer team ID
set -euo pipefail

OS="${1:?usage: sign-macos.sh <os> <binary>}"
BINARY="${2:?usage: sign-macos.sh <os> <binary>}"
[[ "$OS" == "darwin" ]] || exit 0

# A local snapshot has nothing to sign with. The release workflow always does:
# it stops before the build when the certificate is missing.
if [[ -z "${SIGNING_KEYCHAIN:-}" && -z "${CI:-}" ]]; then
  echo "not signed: SIGNING_KEYCHAIN is not set"
  exit 0
fi
: "${SIGNING_KEYCHAIN:?}" "${APPLE_ID:?}" "${APPLE_PASSWORD:?}" "${APPLE_TEAM_ID:?}"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Select by hash: certificates renewed under the same name make a name ambiguous.
IDENTITY="$(security find-identity -p codesigning "$SIGNING_KEYCHAIN" |
  awk '/"Developer ID Application: / && !found { print $2; found = 1 }')"
[[ -n "$IDENTITY" ]] || {
  echo "error: no Developer ID Application identity in the signing keychain" >&2
  exit 1
}

# The hardened runtime is required for notarization.
codesign --force --timestamp --options runtime \
  --keychain "$SIGNING_KEYCHAIN" --sign "$IDENTITY" "$BINARY"
codesign --verify --strict --verbose=2 "$BINARY"

# A bare binary can be notarized only inside an archive, and a ticket cannot be
# stapled to it. macOS looks the ticket up online instead.
ditto -ck "$BINARY" "$WORK/notarize.zip"

AUTH=(--apple-id "$APPLE_ID" --password "$APPLE_PASSWORD" --team-id "$APPLE_TEAM_ID")
RESULT="$(xcrun notarytool submit "$WORK/notarize.zip" "${AUTH[@]}" \
  --wait --timeout 30m --output-format json)" || true

# notarytool can exit 0 for a rejected submission, so check the status itself.
STATUS="$(plutil -extract status raw -o - - <<<"$RESULT" 2>/dev/null)" || STATUS=""
if [[ "$STATUS" != "Accepted" ]]; then
  echo "error: notarization failed (status: ${STATUS:-unknown})" >&2
  echo "$RESULT" >&2
  ID="$(plutil -extract id raw -o - - <<<"$RESULT" 2>/dev/null)" || ID=""
  [[ -z "$ID" ]] || xcrun notarytool log "$ID" "${AUTH[@]}" >&2 || true
  exit 1
fi
echo "notarized $BINARY"
