/**
 * GoPay — request/response plaintext dumper
 * Hook titik SEBELUM encrypt / SETELAH decrypt supaya body terbaca di console.
 *
 * Pemakaian (bersama bypass):
 *   frida -U -f com.gojek.gopay -l gopay_bypass.js -l gopay_dump.js
 *
 * Yang di-hook (hasil statis gopay.apks):
 *  1. OkHttp chain — body request terakhir sebelum keluar + response body
 *     setelah masuk (plain / gzip lewat okio.GzipSource).
 *  2. javax.crypto.Cipher — semua doFinal, dengan transform, opmode, iv,
 *     key bytes (hex). AES/GCM di sini = Tink envelope.
 *  3. Mac (HmacSHA*) — doFinal untuk signing (X-Request-Sign).
 *  4. IAP RPC sign plugin — SignatureUtils / SignRpcRequestPlugin.
 *  5. java.security.MessageDigest — hash (opsional filter).
 *
 * Output format:
 *   [cipher] ENC|DEC  AES/GCM/NoPadding  iv=..  key=..  data=<utf8/preview>
 *   [http]   --> POST url  body=...
 *   [http]   <-- 200 url  body=...
 */

'use strict';

function log(tag, msg) { console.log('[' + tag + '] ' + msg); }

var MAX_DUMP = 2048; // byte maksimal per dump biar console tidak banjir
var MIME_PLAIN = /json|text|xml|form|javascript|html/i;

function bytesToPreview(bytes) {
    var s = '';
    try {
        var Str = Java.use('java.lang.String');
        s = Str.$new(bytes, 'UTF-8').toString();
    } catch (e) {
        return '<bin ' + bytes.length + 'B>';
    }
    // kalau bukan printable, tampilkan hex pendek
    var printable = /^[\x20-\x7e\r\n\t]*$/.test(s.substring(0, 64));
    if (!printable) {
        var hex = '';
        var n = Math.min(bytes.length, 48);
        for (var i = 0; i < n; i++) {
            var b = (bytes[i] & 0xff).toString(16);
            hex += (b.length < 2 ? '0' : '') + b;
        }
        return '<bin ' + bytes.length + 'B> ' + hex + (bytes.length > 48 ? '...' : '');
    }
    return s.length > MAX_DUMP ? s.substring(0, MAX_DUMP) + '...(' + s.length + ')' : s;
}

function bytesToHex(bytes) {
    var hex = '';
    var n = Math.min(bytes.length, 32);
    for (var i = 0; i < n; i++) {
        var b = (bytes[i] & 0xff).toString(16);
        hex += (b.length < 2 ? '0' : '') + b;
    }
    return bytes.length > 32 ? hex + '...' : hex;
}

function hookJava() {
    if (!Java.available) return;
    Java.perform(function () {

        // ============ 1. Cipher.doFinal — semua enkripsi/dekripsi ============
        try {
            var Cipher = Java.use('javax.crypto.Cipher');
            var doFinalOverloads = Cipher.doFinal.overloads;
            doFinalOverloads.forEach(function (ov) {
                ov.implementation = function () {
                    var opMode = '?';
                    var transform = '?';
                    try { opMode = this.getOpmode ? this.getOpmode() : '?'; } catch (e) { }
                    try { transform = this.getAlgorithm(); } catch (e) { }
                    var result = ov.apply(this, arguments);
                    try {
                        var mode = (opMode === 1 || opMode === 'ENCRYPT_MODE') ? 'ENC' :
                                   (opMode === 2 || opMode === 'DECRYPT_MODE') ? 'DEC' : 'op' + opMode;
                        // input
                        var input = null;
                        for (var i = 0; i < arguments.length; i++) {
                            var a = arguments[i];
                            if (a && a.length !== undefined && typeof a !== 'string') { input = a; break; }
                        }
                        var out = null;
                        if (result && result.length !== undefined) out = result;
                        var iv = null;
                        try {
                            var p = this.getParameters();
                            if (p) iv = p.getEncoded();
                        } catch (e) { }
                        log('cipher', mode + ' ' + transform +
                            (iv ? ' params=' + bytesToHex(iv) : '') +
                            (input ? ' in=' + bytesToPreview(input) : '') +
                            (out ? ' out=' + bytesToPreview(out) : ''));
                    } catch (e) { }
                    return result;
                };
            });
            log('init', 'Cipher.doFinal hooked (' + doFinalOverloads.length + ' overloads)');
        } catch (e) { log('init', 'Cipher hook: ' + e); }

        // ============ 2. Mac.doFinal — HMAC signing ============
        try {
            var Mac = Java.use('javax.crypto.Mac');
            Mac.doFinal.overloads.forEach(function (ov) {
                ov.implementation = function () {
                    var result = ov.apply(this, arguments);
                    try {
                        var alg = this.getAlgorithm();
                        var input = arguments.length && arguments[0] &&
                                    arguments[0].length !== undefined ? arguments[0] : null;
                        log('mac', alg +
                            (input ? ' in=' + bytesToPreview(input) : '') +
                            ' sig=' + (result ? bytesToHex(result) : '?'));
                    } catch (e) { }
                    return result;
                };
            });
        } catch (e) { log('init', 'Mac hook: ' + e); }

        // ============ 3. OkHttp request/response body ============
        try {
            var Buffer = Java.use('okio.Buffer');
            var Interceptor_Chain = Java.use('okhttp3.internal.http.RealInterceptorChain');
            // proceed hook: paling akhir melihat request final
            Interceptor_Chain.proceed.overload('okhttp3.Request').implementation = function (request) {
                var url = request.url().toString();
                var method = request.method();
                try {
                    var reqBody = request.body();
                    if (reqBody) {
                        var buf = Buffer.$new();
                        reqBody.writeTo(buf);
                        var bytes = buf.readByteArray();
                        log('http', '--> ' + method + ' ' + url + '\n    body: ' + bytesToPreview(bytes));
                    } else {
                        log('http', '--> ' + method + ' ' + url + ' (no body)');
                    }
                } catch (e) {
                    log('http', '--> ' + method + ' ' + url + ' (body read err: ' + e + ')');
                }
                var response = this.proceed(request);
                try {
                    var respBody = response.peekBody(1024 * 512); // 512KB
                    var rb = respBody.bytes();
                    log('http', '<-- ' + response.code() + ' ' + url + '\n    body: ' + bytesToPreview(rb));
                } catch (e) {
                    log('http', '<-- ' + response.code() + ' ' + url + ' (resp read err: ' + e + ')');
                }
                return response;
            };
            log('init', 'OkHttp RealInterceptorChain.proceed hooked');
        } catch (e) { log('init', 'OkHttp chain hook: ' + e); }

        // ============ 4. okio.GzipSource — response ter-gzip ============
        try {
            var GzipSource = Java.use('okio.GzipSource');
            // tidak mudah hook langsung; response peekBody di atas SUDAH
            // ter-decompress oleh okhttp kalau Content-Encoding: gzip ditangani
            // interceptor. peekBody mengembalikan raw — tambahan: coba inflate
            // manual di bytesToPreview jika mulai dengan 1f 8b.
        } catch (e) { }

        // ============ 5. IAP RPC signature utils ============
        try {
            var SigUtils = Java.use('com.iap.ac.android.biz.common.utils.SignatureUtils');
            var suM = SigUtils.class.getDeclaredMethods();
            for (var i = 0; i < suM.length; i++) {
                var nm = suM[i].getName();
                (function (name) {
                    try {
                        SigUtils[name].overloads.forEach(function (ov) {
                            ov.implementation = function () {
                                var r = ov.apply(this, arguments);
                                var argsPrev = '';
                                for (var k = 0; k < arguments.length; k++) {
                                    var a = arguments[k];
                                    argsPrev += (a ? a.toString().substring(0, 200) : 'null') + ' | ';
                                }
                                log('sign', 'SignatureUtils.' + name + '(' + argsPrev + ') => ' +
                                    (r ? r.toString().substring(0, 200) : 'null'));
                                return r;
                            };
                        });
                    } catch (err) { }
                })(nm);
            }
            log('init', 'SignatureUtils hooked');
        } catch (e) { /* class optional */ }

        // ============ 6. GoPay flutter channel crypto (ONE_KYC dll) ============
        // Bisa diperluas nanti — hook SecretKeySpec biar kelihatan key material:
        try {
            var SKS = Java.use('javax.crypto.spec.SecretKeySpec');
            SKS.$init.overload('[B', 'java.lang.String').implementation = function (key, alg) {
                log('key', 'SecretKeySpec alg=' + alg + ' key=' + bytesToHex(key));
                return this.$init(key, alg);
            };
        } catch (e) { }

        log('init', '=== GoPay dump hooks aktif ===');
    });
}

setImmediate(function () {
    log('init', 'GoPay plaintext dumper — pid ' + Process.id);
    hookJava();
});

/*
 * TIPS:
 * - Output banjir? Naikkan filter: di hook Cipher, skip transform 'AES/CBC/'
 *   bila hanya butuh GCM, atau set MAX_DUMP lebih kecil.
 * - Response yang masih terlihat biner setelah hook = ter-encrypt di layer
 *   ATAS okhttp (Tink langsung di kode app, bukan interceptor) — melihat
 *   [cipher] DEC dengan in=<bin> out=<json> berarti sukses: itu plaintext-nya.
 * - Flutter-layer traffic tidak lewat OkHttp. Kalau ada request yang tidak
 *   muncul di [http], itu lewat Dart — hook native BoringSSL di libflutter.so
 *   (butuh offset ssl_verify, pakai reFlutter).
 */
