# GAMAV P12/PFX Packager

An original, GitHub Pages-ready browser tool for creating, inspecting and extracting PKCS#12 (`.p12` / `.pfx`) files. It is inspired by common PKCS#12 workflows, but uses GAMAV branding and an independent UI; it is not a copy of Hexlyst.

## Features

### Package
- Import an RSA private key in PEM form (PKCS#1 / PKCS#8; encrypted RSA PEM when supported by node-forge).
- Import the matching X.509 signer/leaf certificate.
- Add multiple intermediate and/or root certificates in PEM files (multiple certificates in one PEM file are supported).
- The tool identifies the leaf certificate by signing a test challenge with the private key and verifying it with the certificate public key.
- Attempts to order the chain by issuer/subject relationships and verifies each issuer signature link.
- Optionally include a self-signed root certificate in the PKCS#12 container. The default is off because the root is normally kept separately as a trust anchor.
- Export password-protected `.p12` or `.pfx` with node-forge's AES-256 default or Triple-DES compatibility preset.

### Extract / Inspect
- Open a password-protected `.p12` / `.pfx` file.
- Enumerate contained certificates and supported private key bags.
- Identify the signer/leaf by matching the contained private key to a certificate public key (not by file order).
- Display Subject, Issuer, serial number, validity dates, CA flag, path-length constraint, key usage and SHA-256 fingerprint.
- Export individual certificates and the certificate chain as PEM.
- Private-key export is a separate, explicit action with a confirmation warning.

## Important scope and limitations

- This is a PKCS#12 packager / inspector, **not** a PDF signing application and **not** a CA issuance tool.
- It does not issue an official Indian DSC, Class 3 certificate, Aadhaar eSign, or a publicly trusted CA certificate.
- It does not automatically add a root certificate to Android, Windows, Adobe Acrobat, or another verifier's trust store.
- Including a root certificate in a P12 file does not make it trusted.
- Chain checking in this first version checks issuer/subject linkage, signature links, dates, and whether a self-signed root was supplied. It is not a full RFC 5280 path validator and does not check OCSP, CRLs, policy constraints, name constraints, or timestamp evidence.
- RSA PEM keys are supported in this version. EC keys, HSM/USB DSC tokens, encrypted PKCS#8 variants that node-forge cannot decrypt, and all vendor-specific PKCS#12 variants are not guaranteed.
- The “Modern” format is node-forge's AES-256 PKCS#12 option. The “Compatibility” mode uses Triple-DES for older consumers; prefer Modern unless the target application requires compatibility.
- The P12/PFX must be tested in the exact target app / OS. Some older consumers have limited PKCS#12 algorithm support.

## Privacy and security

- The application code does not upload files, keys, passwords, or generated P12/PFX data. It does not use a backend, analytics, cookies, or browser storage.
- The page loads the pinned `node-forge@1.3.1` browser library from jsDelivr. That CDN receives a request for the public JavaScript library only; the app does not send certificate or key data to the CDN.
- The page requires an internet connection to load the library. For a fully self-hosted deployment, download the official `forge.min.js` from the node-forge 1.3.1 package, save it as `assets/forge.min.js`, and change the script tag in `index.html` to `./assets/forge.min.js`. The third-party library license must be kept with that file.
- Never place private keys, P12/PFX files, passwords, test secrets, or production credentials in the GitHub repository.
- Use only test keys in a browser tool unless you have independently reviewed the device, browser, dependency, and deployment security.
- A P12/PFX often contains a usable private key. Anyone with the file and password may be able to use that identity. Store both securely and separately.

## GitHub Pages deployment

1. Create a new **private or public** GitHub repository (the source can be public, but do not upload your certificate material).
2. Upload `index.html`, `styles.css`, `app.js`, `README.md`, `LICENSE`, and `THIRD_PARTY_NOTICES.md` to the repository root.
3. Open **Settings → Pages**.
4. Under **Build and deployment**, select **Deploy from a branch**.
5. Choose the `main` branch and `/ (root)` folder, then Save.
6. Wait for GitHub Pages to publish and open the generated Pages URL.
7. Test using newly generated throwaway RSA test keys and certificates before using your own material.

## Local testing

You may open `index.html` directly in a modern browser if it permits loading the CDN script from a local page. If not, run a simple local static server, for example:

```bash
python -m http.server 8000
```

Then open `http://localhost:8000` in your browser.

## Dependencies

- node-forge 1.3.1 — browser cryptography and PKCS#12 implementation. See `THIRD_PARTY_NOTICES.md`.

## Project structure

```text
GAMAV-P12-PFX-Packager/
├── index.html
├── styles.css
├── app.js
├── README.md
├── README_TAMIL.md
├── LICENSE
├── THIRD_PARTY_NOTICES.md
└── assets/
    └── README.md
```
