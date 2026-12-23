# Touch ID for a nailed hardware token

The optional **NailedCTK** scheme builds a macOS 14+ menu bar app and a
CryptoTokenKit extension. It supports one existing P-256 identity protected
by an application password. The regular nailed target, PKCS#11 library,
installer and VPN profiles are unchanged.

## Build and try it

Use a dedicated test Mac or account with Touch ID, Xcode 16 or later and
a test certificate already imported into nailed. Keep your original PIN.
Only opt in if your organization's policy permits saving it.

1. Open `nailed.xcodeproj`. Choose **NailedCTK** and **My Mac**. Sign the app
   and **NailedTokenExtension** with the same team. The app needs the original
   nailed Keychain group, its own PIN group and the shared XPC app group.
   A different team's build cannot assume access to an installed identity.
   Use a matching development build of nailed and a separate test identity.
2. Run the scheme and open the key menu. Choose **Show Certificate** and
   compare the SHA-256 fingerprint with your expected certificate.
3. Choose **Enable with Touch ID…** and enter the existing nailed PIN.
   The app verifies a fresh challenge before saving the PIN and registering
   the certificate. Keep NailedCTK open while signing.
4. In OpenVPN Connect, use a test profile configured for an external
   certificate. Select the matching certificate under **Hardware Tokens**.
   If several entries look identical, stop and check their fingerprints.
   Approve Touch ID only when you just requested a signature.
5. Choose **Disable and Forget PIN…** before changing certificates or
   removing the app. This removes the token and its saved PIN. The original
   key, certificate and PKCS#11 setup stay in place. Quitting alone stops
   the signer and preserves the registration for the next launch.

## Security and review notes

The sandboxed extension has no entitlement for either Keychain group.
It sends the certificate fingerprint and a 32-byte digest over XPC. Both
ends check the peer's signing identifier and team. The listener also checks
the user ID. The signer checks the current identity, registration and
certificate dates, reads the PIN with a fresh authentication context and
calls NailedCore. Both sides verify the signature. The signer never exports
the private key. The PIN is available in process memory during signing.

The PIN entry is local to this device and bound to the current biometric
enrollment. If fingerprints change, disable and set up the token again.
Other applications can request signatures. Touch ID authorizes a signature
without authenticating the originating VPN application or its server.

The companion registers a temporary launchd job in the current GUI session.
There is no login item. The job monitors the menu process and the app
requests removal on quit. If both processes are killed, check for a stale
job before restarting. Distribution signing and notarization for this
additional target are outside the existing release workflow.

## Manual checks before release

- Reject a wrong PIN and a missing, expired or mismatched certificate.
- Cancel Touch ID. Confirm that signing fails and no PIN fallback appears.
- Confirm a successful TLS handshake with the expected client fingerprint.
- Quit the companion, confirm signing stops, then reopen and reconnect
  with Touch ID without re-entering the PIN.
- Disable the token, verify removal and check the original PKCS#11 flow.
