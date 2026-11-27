# RadAir Release Signing & Verification Guide

RadAir separates **cryptographic supply-chain integrity** (always enabled on every tagged GitHub Release) from **optional commercial/OS CA code signing** (Authenticode on Windows and Developer ID + Apple Notarization on macOS).

---

## 1. Three-Layer Release Trust Model

| Layer | Mechanism | Cost / Requirement | Status in `.github/workflows/release.yml` |
| :--- | :--- | :--- | :--- |
| **1. Built-in Supply Chain Provenance** | `SHA256SUMS.txt` + GitHub **SLSA Build Provenance Attestation** (`actions/attest-build-provenance@v2`, Sigstore OIDC) | Free on public GitHub repositories (`id-token: write`, `attestations: write`) | **Active by default** on every `v*` tag release |
| **2. Maintainer GPG Checksum Signature** | Detached ASCII-armored PGP signature (`SHA256SUMS.txt.asc`) | Free maintainer GPG key stored in GitHub Secrets | **Secret-gated** (`GPG_PRIVATE_KEY` + optional `GPG_PASSPHRASE`) |
| **3. Native OS Binary Signing** | Windows Authenticode PE signing (`signtool.exe` + RFC 3161 timestamp) & macOS Developer ID (`codesign --options runtime` + `xcrun notarytool`) | Paid CA / Apple Developer Program membership (`$99/yr`), or free OSS Authenticode via [SignPath.io](https://signpath.io/) | **Secret-gated** (`WINDOWS_CERT_*`, `MACOS_CERT_*`, `APPLE_*`); falls back cleanly to unsigned Windows PE / ad-hoc macOS `codesign -` when secrets are unset |

> **Important Security Note:** Without an EV/OV Authenticode certificate from a Windows-trusted Root CA (or Apple Developer ID + notarization), Windows Microsoft Defender SmartScreen and macOS Gatekeeper show an *"Unknown Publisher"* prompt regardless of GPG or Sigstore signatures. Users can cryptographically verify that binaries came unmodified from the exact source commit via `SHA256SUMS.txt` and `gh attestation verify` below.

---

## 2. Verifying Official Releases (End Users)

### SHA-256 integrity check
```bash
# Linux (checks whichever downloaded release files exist in the current directory)
sha256sum --ignore-missing -c SHA256SUMS.txt

# macOS (checks whichever downloaded release files exist in the current directory)
shasum -a 256 --ignore-missing -c SHA256SUMS.txt

# Windows PowerShell
Get-Content SHA256SUMS.txt | ForEach-Object {
  $expected, $file = $_ -split '\s+', 2
  $name = $file.Trim()
  if (Test-Path $name) {
    $actual = (Get-FileHash $name -Algorithm SHA256).Hash.ToLower()
    [PSCustomObject]@{ File = $name; Match = ($actual -eq $expected.ToLower()) }
  }
}
```

### B. GitHub SLSA / Sigstore Build Provenance Verification
Requires [GitHub CLI (`gh`)](https://cli.github.com/):
```bash
gh attestation verify RadAir.exe --owner sarsdev-tr
gh attestation verify radair-linux-x86_64.tar.gz --owner sarsdev-tr
gh attestation verify RadAir-macos-universal.dmg --owner sarsdev-tr
```

### Optional maintainer GPG check

Release tags include `SHA256SUMS.txt.asc` and `radair-release-pubkey.asc` only when optional maintainer GPG signing secrets are enabled in the repository workflow. When both files are present alongside the release assets, verify the detached signature with GPG:

```bash
gpg --import radair-release-pubkey.asc
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
```

---

## 3. Enabling Optional Signing Secrets in GitHub Actions

Configure any of the following **Repository Secrets** under **Settings -> Secrets and variables -> Actions** to enable additional signing tiers automatically on the next `v*` tag push:

### Option A: Maintainer GPG Checksum Signature (Free)
- `GPG_PRIVATE_KEY`: ASCII-armored private key (`gpg --export-secret-keys --armor <KEY_ID>`).
- `GPG_PASSPHRASE`: *(Optional)* Key passphrase if protected.

### Option B: Windows Authenticode Signing (`signtool.exe`)
Free for qualifying open-source projects via [SignPath.io](https://signpath.io/) / Certum Open Source Code Signing, or standard DigiCert/Sectigo/SSL.com OV/EV certificates:
- `WINDOWS_CERT_PFX_B64`: Base64-encoded `.pfx` / `.p12` Authenticode certificate (`[Convert]::ToBase64String([IO.File]::ReadAllBytes("cert.pfx"))`).
- `WINDOWS_CERT_PASSWORD`: Password protecting the `.pfx` container.

The workflow decodes the `.pfx` to a temporary file during the `windows-latest` job, signs `dist/windows/RadAir.exe` using SHA-256 (`/fd sha256`) and RFC 3161 timestamping (`http://timestamp.digicert.com`), runs `signtool verify /pa`, removes the temporary `.pfx` inside a `finally` block, and packages `radair-windows-x86_64.zip` + `SHA256SUMS.txt` from the signed binary.

### Option C: macOS Developer ID Signing & Notarization
Requires an Apple Developer Program account (`$99/yr`):
- `MACOS_CERT_P12_B64`: Base64-encoded `.p12` containing the **Developer ID Application** certificate (`base64 -i DevID.p12`).
- `MACOS_CERT_PASSWORD`: `.p12` export password.
- `MACOS_SIGN_IDENTITY`: *(Optional)* Explicit common name if multiple identities exist inside the `.p12`; defaults cleanly when omitted or auto-detected via `security find-identity`.
- `APPLE_ID`: Apple Developer account email (enables `notarytool` + `stapler` when set alongside Team ID & app-specific password).
- `APPLE_TEAM_ID`: 10-character Apple Developer Team ID.
- `APPLE_APP_PASSWORD`: App-specific password from `appleid.apple.com`.

When `MACOS_CERT_P12_B64` is omitted, `.github/workflows/release.yml` performs universal `lipo` linking followed by ad-hoc `codesign --force --deep --sign -` so builds remain reproducible without paid credentials.
