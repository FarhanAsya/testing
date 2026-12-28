# testing

Kumpulan hasil reverse engineering tooling. Untuk riset keamanan / pembelajaran pada akun milik sendiri.

## Struktur

### sevima-quiz/
Reverse engineering x-signature `api.edlink.id` (kuliah.unsia.ac.id).

- `edlink_client.py` — client + `sign()` HMAC-SHA256 (terverifikasi vs HAR), enkripsi/dekripsi AES-256-CBC request/response, dan alur quiz (`EdlinkQuiz`: start/detail/answer/finish/done/rank).
- `xsig_findings.md` — catatan algoritma signature.

### shopeepay/
`com.shopeepay.id` v1.69.08 — Frida script bypass SSL pinning (OkHttp CertificatePinner, 4 pin), root detection (scottyab rootbeer + deviceinfo), filter /proc/self/maps.

- `shopeepay_bypass.js`

### gopay/
`com.gojek.gopay` — Frida script bypass + plaintext dumper.

- `gopay_bypass.js` — pinning (OkHttp + IAPSslPinner), root/Magisk (libaf-android), ptrace anti-debug, PlayIntegrity.
- `gopay_dump.js` — hook `Cipher.doFinal`/`Mac.doFinal`/`SecretKeySpec` + OkHttp chain untuk melihat plaintext body (Tink AES-GCM).

## Pemakaian

```bash
# ShopeePay
frida -U -f com.shopeepay.id -l shopeepay/shopeepay_bypass.js

# GoPay (bypass + dump plaintext)
frida -U -f com.gojek.gopay -l gopay/gopay_bypass.js -l gopay/gopay_dump.js

# Sevima/Edlink client
EDLINK_TOKEN=<token ?t= dari SSO> python3 sevima-quiz/edlink_client.py
```
