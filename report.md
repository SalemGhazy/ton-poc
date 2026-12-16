# TON Connect Origin & Domain Spoofing via Unvalidated Manifest URL in MyTonWallet

## Summary
When MyTonWallet handles a TON Connect connection request initiated via a QR code scan or a `tc://` deep link, the incoming request lacks a verified `request.url` (`undefined`). Instead of validating that the `url` declared inside `tonconnect-manifest.json` matches the origin hosting the manifest, MyTonWallet blindly trusts `dappMetadata.url`.

As a result, an attacker can host a malicious `tonconnect-manifest.json` on an arbitrary domain (`attacker.tld/manifest.json`) while declaring `"url": "https://getgems.io"` (or any legitimate TON dApp). MyTonWallet displays `getgems.io` as the verified dApp origin in the approval prompt (violating the **Approval Origin Display** security guarantee), signs a valid Ed25519 `ton_proof` authentication payload bound to `domain.value = "getgems.io"`, and persists the spoofed origin in storage for subsequent `signData` calls.

---

## Root Cause Analysis

1. **Missing Origin Validation in `TonConnectAdapter.connect`:**
   * **File:** `src/api/dappProtocols/adapters/tonConnect/index.ts` (lines 982–991 & lines 348–355)
   * When a user scans a QR code or opens a `tc://` deep link, `handleDeepLink` constructs the request without a trusted browser `url` (`request.url` is `undefined`).
   * Inside `TonConnectAdapter.connect`, `const url = request.url || dappMetadata.url;` falls back directly to `dappMetadata.url` from the attacker's JSON file without verifying that `new URL(dappMetadata.url).origin === new URL(manifestUrl).origin`.

2. **Unused Helper Function (`resolveTonConnectDappUrl`) Already Exists in Codebase:**
   * **File:** `src/api/dappProtocols/adapters/tonConnect/identity.ts` (tested in `identity.test.ts`)
   * The codebase already contains `resolveTonConnectDappUrl()`, specifically written to prevent domain spoofing when `request.url` is missing by comparing the manifest host against the declared dApp URL. However, it is never imported or called in `index.ts`.

3. **Cryptographic `ton_proof` & `signData` Signing Under Spoofed Origin:**
   * **Files:** `src/api/dappProtocols/adapters/tonConnect/index.ts` (lines 382–433) and `src/api/chains/ton/dapp.ts` (line 134)
   * MyTonWallet extracts `new URL(url).host` (`getgems.io`), signs the `ton_proof` challenge with the user's private key, and returns the valid signature to the attacker's SSE bridge session. The spoofed `url` is also persisted via `addDapp` for subsequent `signData` requests.

---

## Proof of Concept (PoC)

The runnable PoC files (`index.html` and `manifest.json`) are attached directly to this Gist (and verified live using `https://raw.githubusercontent.com/SalemGhazy/ton-poc/main/manifest.json`).

### Steps to Reproduce
1. Serve the attached `index.html` locally over HTTP (e.g., `python3 -m http.server 8080`) and open `http://localhost:8080` in a browser.
2. Click **Connect Wallet** and scan the generated QR code using the official **MyTonWallet** app.
3. Observe that MyTonWallet displays **"Getgems Official"** and **`getgems.io`** as the requesting dApp instead of `raw.githubusercontent.com`.
4. Approve the connection. MyTonWallet signs the Ed25519 `ton_proof` challenge with `domain.value = "getgems.io"` and sends the valid proof back to the test page.

---

## Verification Screenshots

<!-- ارفع الصورتين هنا -->

---

## Security Impact
* **dApp Authentication Bypass / Account Takeover:** Any TON dApp relying on `ton_proof` for user authentication verifies the Ed25519 signature against the user's wallet address and `domain.value`. An attacker can trick a victim into scanning a malicious QR code or opening a deep link, capture the signed `ton_proof` for `getgems.io` (or any target dApp), and authenticate as the victim on the target dApp.
* **Arbitrary `signData` Forgery:** Because the spoofed origin is saved in the persistent dApp session, subsequent `signData` requests are signed under the victim dApp's domain namespace.

---

## Remediation
1. Wire `resolveTonConnectDappUrl` from `src/api/dappProtocols/adapters/tonConnect/identity.ts` into `TonConnectAdapter.connect` (`src/api/dappProtocols/adapters/tonConnect/index.ts`, line 349):
   ```ts
   const url = resolveTonConnectDappUrl({
     requestUrl: request.url,
     manifestUrl: message.protocolData.manifestUrl,
     declaredUrl: dappMetadata.url,
   });
   ```
2. Reject or flag connections where `request.url` is `undefined` and `new URL(dappMetadata.url).origin !== new URL(message.protocolData.manifestUrl).origin`, and block `ton_proof` and `signData` signing for unverified origins.
