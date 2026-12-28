/**
 * GoPay (com.gojek.gopay) — SSL pinning bypass + root detection bypass + anti-anti-Frida
 * Target: gopay.apks (apkcube)
 *
 * Pakai:
 *   frida -U -f com.gojek.gopay -l gopay_bypass.js
 *   (spawn mode; anti-fraud SDK init di Application.onCreate)
 *
 * ============================================================
 * KENAPA REQUEST DI FIDDLER "TIDAK TERBACA" (garbled/binary):
 * ============================================================
 * 1. Body request/response di-ENKRIPSI, bukan plain JSON:
 *    - Tink AES-GCM (header X-AES-GCM di classes2.dex; com.google.crypto.tink,
 *      AES/GCM/NoPadding + RSA/ECB) — GoPay mengenkripsi payload API sebelum
 *      dikirim. Fiddler hanya melihat ciphertext base64/binary.
 *    - Sebagian response juga gzip. Ini by design; bukan pinning yang gagal.
 *    => Bypass pinning membuat MITM berhasil TERHUBUNG, tapi isi tetap
 *       ciphertext. Untuk membaca isi: hook Tink (aead.encrypt/decrypt)
 *       atau hook sebelum-encrypt/sebelum-decrypt di layer app.
 * 2. Flutter layer (libapp.so, Dart AOT): sebagian API lewat Dart HttpClient,
 *    tidak lewat OkHttp — hook OkHttp saja tidak cukup.
 *
 * ============================================================
 * Hasil statis dari APK:
 * ============================================================
 * - Pinning:
 *    * com.iap.ac.android.biz.common.rpc.ssl.IAPSslPinner
 *      + com.iap.ac.android.common.rpc.interfaces.SslPinningPlugin (Alipay IAP SDK,
 *      string "Certificate pinning failure! Peer certificate chain:")
 *    * javax.net.ssl.HttpsURLConnection + HostnameVerifier paths (classes.dex)
 *    * Flutter: SecurityContext (libapp.so) — pinning via Dart pun mungkin
 * - Root/Emulator:
 *    * libaf-android.so (anti-fraud, ThreatMetrix-style): baca /proc/self/maps,
 *      /proc/mounts, /proc/self/status; deteksi magisk (packages_with_magisk_modules,
 *      /debug_ramdisk/magisk32), XPOSED, kingroot, supolicy, hook_process_found,
 *      tracer_pid, suspicious_files, emulator_file_location
 *    * libhdc953.so: ptrace (anti-debug)
 *    * Dex: isRooted/isEmulator flags (com.gojek.* model, classes3.dex),
 *      XPOSED + de.robv.android.xposed strings (classes2.dex),
 *      PlayIntegrity plugin (co.id.gopay.plugin.play_integrity.PlayIntegrity)
 * - Anti-Frida: TIDAK ADA string frida di native lib; yang ada "frida detection
 *   error" string di classes2.dex (Java-side) + hook detection umum di af-android.
 */

/* + dump & sentinel digabung. sumber: gopay_dump.js, gopay_sentinel.js */

'use strict';


function log(tag, msg) { console.log('[' + tag + '] ' + msg); }

// ============================ JAVA HOOKS ============================
function hookJava() {
    if (!Java.available) return;
    Java.perform(function () {

        // ---------- 1. OkHttp3 CertificatePinner ----------
        try {
            var CertPinner = Java.use('okhttp3.CertificatePinner');
            CertPinner.check.overloads.forEach(function (ov) {
                ov.implementation = function () {
                    log('ssl', 'CertificatePinner.check bypassed');
                    return;
                };
            });
            // versi baru okhttp: check$okhttp
            try {
                CertPinner['check$okhttp'].overloads.forEach(function (ov) {
                    ov.implementation = function () {
                        log('ssl', 'CertificatePinner.check$okhttp bypassed');
                        return;
                    };
                });
            } catch (e) { }
        } catch (e) { log('ssl', 'CertificatePinner: ' + e); }

        // ---------- 2. IAP (Alipay) SslPinner ----------
        try {
            var IAPPinner = Java.use('com.iap.ac.android.biz.common.rpc.ssl.IAPSslPinner');
            var iapM = IAPPinner.class.getDeclaredMethods();
            for (var i = 0; i < iapM.length; i++) {
                var nm = iapM[i].getName();
                (function (name) {
                    try {
                        IAPPinner[name].overloads.forEach(function (ov) {
                            ov.implementation = function () {
                                log('ssl', 'IAPSslPinner.' + name + ' bypassed');
                                return name.indexOf('verify') === 0 ? true : undefined;
                            };
                        });
                    } catch (err) { }
                })(nm);
            }
        } catch (e) { log('ssl', 'IAPSslPinner: ' + e); }

        // ---------- 3. SslPinningPlugin interface ----------
        try {
            var SslPlugin = Java.use('com.iap.ac.android.common.rpc.interfaces.SslPinningPlugin');
            SslPlugin.overloads.forEach(function (ov) { }); // interface — concrete impl di-hook via SSLContext
        } catch (e) { }

        // ---------- 4. SSLContext + TrustManager ----------
        try {
            var X509TM = Java.use('javax.net.ssl.X509TrustManager');
            var SSLContext = Java.use('javax.net.ssl.SSLContext');
            var PassthruTM = Java.registerClass({
                name: 'id.re.GopayPassthruTM',
                implements: [X509TM],
                methods: {
                    checkClientTrusted: function (chain, authType) { },
                    checkServerTrusted: function (chain, authType) {
                        log('ssl', 'checkServerTrusted bypassed');
                    },
                    getAcceptedIssuers: function () { return []; }
                }
            });
            SSLContext.init.overload(
                '[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom'
            ).implementation = function (km, tm, sr) {
                log('ssl', 'SSLContext.init -> trust-all');
                return this.init(km, [PassthruTM.$new()], sr);
            };
        } catch (e) { log('ssl', 'SSLContext: ' + e); }

        // ---------- 5. HttpsURLConnection default hostname verifier ----------
        try {
            var HttpsURL = Java.use('javax.net.ssl.HttpsURLConnection');
            HttpsURL.setDefaultHostnameVerifier.implementation = function (v) {
                log('ssl', 'setDefaultHostnameVerifier -> ALLOW_ALL');
                var AVHV = Java.use('javax.net.ssl.HostnameVerifier');
                // pakai verifier yang selalu true
                var AllowAll = Java.registerClass({
                    name: 'id.re.AllowAllHV',
                    implements: [AVHV],
                    methods: {
                        verify: function (hostname, session) { return true; }
                    }
                });
                return this.setDefaultHostnameVerifier(AllowAll.$new());
            };
            HttpsURL.setHostnameVerifier.implementation = function (v) {
                log('ssl', 'setHostnameVerifier -> ALLOW_ALL');
                var AVHV2 = Java.use('javax.net.ssl.HostnameVerifier');
                var AllowAll2 = Java.registerClass({
                    name: 'id.re.AllowAllHV2',
                    implements: [AVHV2],
                    methods: {
                        verify: function (hostname, session) { return true; }
                    }
                });
                return this.setHostnameVerifier(AllowAll2.$new());
            };
        } catch (e) { }

        // ---------- 6. Play Integrity plugin ----------
        try {
            var PI = Java.use('co.id.gopay.plugin.play_integrity.PlayIntegrity');
            var piM = PI.class.getDeclaredMethods();
            for (var p = 0; p < piM.length; p++) {
                var pn = piM[p].getName();
                if (pn.indexOf('integrity') !== -1 || pn.indexOf('Integrity') !== -1) {
                    (function (name) {
                        try {
                            PI[name].overloads.forEach(function (ov) {
                                ov.implementation = function () {
                                    log('root', 'PlayIntegrity.' + name + ' no-op');
                                    return undefined;
                                };
                            });
                        } catch (err) { }
                    })(pn);
                }
            }
        } catch (e) { /* plugin mungkin lazy-loaded */ }

        log('init', 'Java hooks selesai');
    });
}

// ============================ NATIVE HOOKS ============================
function hookNative() {

    // ---------- 1. fgets filter untuk /proc/self/maps, mounts, status ----------
    var fgetsPtr = Module.findGlobalExportByName('fgets');
    if (fgetsPtr) {
        Interceptor.attach(fgetsPtr, {
            onLeave: function (retval) {
                if (retval.isNull()) return;
                try {
                    var line = Memory.readCString(retval);
                    if (!line) return;
                    if (line.indexOf('frida') !== -1 || line.indexOf('gum-js') !== -1 ||
                        line.indexOf('linjector') !== -1 || line.indexOf('xposed') !== -1 ||
                        line.indexOf('magisk') !== -1 || line.indexOf('substrate') !== -1) {
                        Memory.writeUtf8String(retval, '#\n');
                    }
                } catch (e) { }
            }
        });
        log('native', 'fgets filter aktif');
    }

    // ---------- 2. strstr blind untuk keyword deteksi ----------
    var strstrPtr = Module.findGlobalExportByName('strstr');
    if (strstrPtr) {
        Interceptor.attach(strstrPtr, {
            onEnter: function (args) {
                try {
                    this.needle = Memory.readCString(args[1]);
                    this.bypass = this.needle && (
                        this.needle.indexOf('frida') !== -1 ||
                        this.needle.indexOf('gum-js') !== -1 ||
                        this.needle.indexOf('xposed') !== -1 ||
                        this.needle.indexOf('XPOSED') !== -1 ||
                        this.needle.indexOf('magisk') !== -1 ||
                        this.needle.indexOf('supolicy') !== -1 ||
                        this.needle.indexOf('kingroot') !== -1 ||
                        this.needle.indexOf('substrate') !== -1 ||
                        this.needle.indexOf('/su') !== -1);
                } catch (e) { this.bypass = false; }
            },
            onLeave: function (retval) {
                if (this.bypass && !retval.isNull()) retval.replace(ptr('0'));
            }
        });
        log('native', 'strstr filter aktif');
    }

    // ---------- 3. open/fopen access: filter su/magisk/xposed/frida + log /proc ----------
    var _seenPaths = {};
    ['fopen', 'open', 'openat', 'access', 'stat', 'lstat'].forEach(function (fn) {
        var ptrFn = Module.findGlobalExportByName(fn);
        if (!ptrFn) return;
        var pathIdx = (fn === 'openat') ? 1 : 0;
        Interceptor.attach(ptrFn, {
            onEnter: function (args) {
                try {
                    var p = Memory.readCString(args[pathIdx]);
                    this.path = p;
                    if (p && (p.indexOf('/su') !== -1 || p.indexOf('magisk') !== -1 ||
                              p.indexOf('supolicy') !== -1 || p.indexOf('xposed') !== -1)) {
                        this.fake = true;
                    }
                    // sembunyikan file 'frida*' di direktori data app sendiri
                    // (Frida menulis frida<random>.dex di /data/data/<pkg>/)
                    if (p && p.indexOf('frida') !== -1 &&
                        (p.indexOf('/data/data/com.gojek.gopay') === 0 ||
                         p.indexOf('/data/user/0/com.gojek.gopay') === 0)) {
                        this.fake = true;
                        log('frida', 'HIDE path: ' + p);
                    }
                    // catat fd untuk /proc/self/maps, status, task/*/comm — nanti read() difilter
                    this.isMaps = p && (p === '/proc/self/maps' || p === '/proc/' + Process.id + '/maps');
                    this.isStatus = p && (p === '/proc/self/status' || p === '/proc/' + Process.id + '/status');
                    this.isComm = p && p.indexOf('/proc/') === 0 &&
                        (p.indexOf('/task/') !== -1 || p.indexOf('/self/') !== -1) &&
                        p.substring(p.length - 5) === '/comm';
                    // log akses /proc yang menarik (sekali per path)
                    if (p && (p.indexOf('/proc/self') === 0 || p.indexOf('/proc/' + Process.id) === 0 ||
                              p.indexOf('/proc/') === 0 && (p.indexOf('maps') !== -1 ||
                              p.indexOf('mounts') !== -1 || p.indexOf('cmdline') !== -1 ||
                              p.indexOf('status') !== -1 || p.indexOf('task') !== -1))) {
                        if (!_seenPaths[p]) {
                            _seenPaths[p] = true;
                            log('proc', fn + '(' + p + ')');
                        }
                    }
                } catch (e) { }
            },
            onLeave: function (retval) {
                if (this.fake && !retval.isNull()) {
                    retval.replace(ptr(-1)); // ENOENT
                }
            }
        });
    });
    log('native', 'file-access filter aktif');

    // ---------- 4. ptrace anti-debug (libhdc953.so) ----------
    var ptracePtr = Module.findGlobalExportByName('ptrace');
    if (ptracePtr) {
        Interceptor.attach(ptracePtr, {
            onLeave: function (retval) {
                if (!retval.isNull() && retval.toInt32() === -1) {
                    // biarkan error asli kalau bukan self-attach; umumnya SDK
                    // PTRACE_TRACEME dirinya sendiri — biarkan sukses
                    retval.replace(ptr(0));
                }
            }
        });
        log('native', 'ptrace hook aktif');
    }

    // ---------- 5. read() filter untuk fd /proc/self/maps ----------
    // af-android membaca maps via open()+read() langsung (bukan fgets/FILE*),
    // jadi filter fgets tidak menutupnya. Hook read(): kalau buffer mengandung
    // baris frida/gum-js/linjector, replace baris tersebut dengan padding.
    var openPtr2 = Module.findGlobalExportByName('open');
    var openatPtr2 = Module.findGlobalExportByName('openat');
    var mapsFds = {};   // fd -> 'maps' | 'comm' | 'status'

    function trackMapsFd(path, fd) {
        if (!path) return;
        if (path === '/proc/self/maps' || path === '/proc/' + Process.id + '/maps') {
            mapsFds[fd] = 'maps';
        } else if (path.substring(path.length - 5) === '/comm' && path.indexOf('/proc/') === 0) {
            mapsFds[fd] = 'comm';
        } else if (path === '/proc/self/status' || path === '/proc/' + Process.id + '/status') {
            mapsFds[fd] = 'status';
        }
    }

    if (openPtr2) {
        Interceptor.attach(openPtr2, {
            onEnter: function (args) {
                try { this.p = Memory.readCString(args[0]); } catch (e) { this.p = null; }
            },
            onLeave: function (retval) {
                if (this.p && !retval.isNull()) trackMapsFd(this.p, retval.toInt32());
            }
        });
    }
    if (openatPtr2) {
        Interceptor.attach(openatPtr2, {
            onEnter: function (args) {
                try { this.p = Memory.readCString(args[1]); } catch (e) { this.p = null; }
            },
            onLeave: function (retval) {
                if (this.p && !retval.isNull()) trackMapsFd(this.p, retval.toInt32());
            }
        });
    }

    var readPtr2 = Module.findGlobalExportByName('read');
    if (readPtr2) {
        Interceptor.attach(readPtr2, {
            onEnter: function (args) {
                this.fd = args[0].toInt32();
                this.buf = args[1];
            },
            onLeave: function (retval) {
                var n = retval.toInt32();
                if (n <= 0 || !mapsFds[this.fd]) return;
                try {
                    var kind = mapsFds[this.fd];
                    if (kind === 'comm') {
                        // thread name: jangan biarkan 'gum-js-loop'/'gmain'/'frida' terbaca
                        Memory.writeUtf8String(this.buf, 'app');
                        return;
                    }
                    if (kind === 'status') {
                        var st = Memory.readUtf8String(this.buf, n);
                        if (st && st.indexOf('TracerPid') !== -1) {
                            var st2 = st.replace(/(TracerPid:\s*)\d+/g, function (mm, p1) { return p1 + '0'; });
                            Memory.writeUtf8String(this.buf, st2);
                        }
                        return;
                    }
                    var content = Memory.readUtf8String(this.buf, n);
                    if (content && content.indexOf('frida') !== -1) {
                        // build versi bersih: buang baris yang mengandung frida
                        var lines = content.split('\n');
                        var clean = [];
                        for (var i = 0; i < lines.length; i++) {
                            var L = lines[i];
                            if (L.indexOf('frida') === -1 && L.indexOf('gum-js') === -1 &&
                                L.indexOf('linjector') === -1) {
                                clean.push(L);
                            } else {
                                // ganti dengan baris dummy panjang sama agar ukuran
                                // konsisten (beberapa parser cek alignment)
                                clean.push('#' + new Array(Math.max(1, L.length)).join('#'));
                            }
                        }
                        var out = clean.join('\n');
                        if (out.length >= n) out = out.substring(0, n);
                        Memory.writeUtf8String(this.buf, out);
                    }
                } catch (e) { }
            }
        });
        log('native', 'read() maps filter aktif');
    }

    // ---------- 6. anti-frida process scan: sembunyikan cmdline frida-server ----------
    // af-android enumerasi /proc/<pid>/cmdline. Frida-server jalan sebagai proses
    // terpisah TIDAK bisa disembunyikan dari dalam app (beda cgroup). Solusi:
    // rename frida-server sebelum start, atau jalankan dengan nama non-frida:
    //   cp frida-server /data/local/tmp/FS0 && /data/local/tmp/FS0
    // plus: hook readdir di /proc hanya dari dalam app tidak cukup karena scan
    // baca /proc root. Yang bisa: pastikan nama proses tidak mengandung 'frida'.

    log('native', 'read() maps filter terpasang');
}

// ============================ FLUTTER LAYER ============================
// libapp.so (Dart AOT) — sebagian request lewat Dart. Dart SSL pakai BoringSSL
// di libflutter.so. Untuk bypass penuh MITM di Flutter:
//   - reFlutter atau patch libflutter.so (ssl_verify_result) lebih andal
//   - script ini tetap coba hook BoringSSL generik:
function hookFlutter() {
    try {
        var flutter = Process.findModuleByName('libflutter.so');
        if (!flutter) return;
        // Cari ssl_verify_peer_cert / ssl_verify_channel_id — vary per build.
        // Pendekatan generik: cari symbol export 'ssl_verify'
        var exps = flutter.enumerateExports();
        var hooked = 0;
        exps.forEach(function (e) {
            if (e.name === 'ssl_verify' || e.name.indexOf('ssl_client') !== -1) {
                log('flutter', 'export: ' + e.name + ' @ ' + e.address);
                hooked++;
            }
        });
        if (hooked === 0) {
            log('flutter', 'Tidak ada export ssl_verify — Flutter release stripped.');
            log('flutter', 'Gunakan reFlutter atau patch offset ssl_verify di libflutter.so');
        }
    } catch (e) { log('flutter', String(e)); }
}




// (log sudah didefinisikan)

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

function hookJavaDump() {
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



// (log sudah didefinisikan)

function hookJavaSentinel() { Java.perform(function () {

    // ============ 1. Hook Flutter platform messages (dua arah) ============
    // Sentinel pakai channel:
    //   com.gopay.sentinel/method   (Dart -> native, method call)
    //   com.gopay.sentinel/events   (Dart -> native, event listen; native -> Dart push)
    // handlePlatformMessage = Dart -> native, dispatchPlatformMessage = native -> Dart.
    function _bufStr(bb) {
        try {
            if (!bb) return '';
            var dup = bb.duplicate();
            var n = dup.remaining();
            var len = Math.min(n, 128);
            var arr = Java.array('byte', new Array(len).fill(0));
            dup.get(arr, 0, len);
            var Str = Java.use('java.lang.String');
            var asc = Str.$new(arr, 'UTF-8').toString().replace(/[^\x20-\x7e]/g, '.');
            var hex = '';
            for (var i = 0; i < len; i++) {
                var b = (arr[i] & 0xff).toString(16);
                hex += (b.length < 2 ? '0' : '') + b;
            }
            return asc + ' | hex=' + hex;
        } catch (e) { return 'ERR:' + e; }
    }
    try {
        var FlutterJNI = Java.use('io.flutter.embedding.engine.FlutterJNI');
        ['handlePlatformMessage', 'dispatchPlatformMessage'].forEach(function (mn) {
            try {
                FlutterJNI[mn].overloads.forEach(function (ov) {
                    ov.implementation = function () {
                        try {
                            var ch = (arguments.length > 0 && arguments[0] !== null)
                                ? arguments[0].toString() : '';
                            if (ch && ch.indexOf('sentinel') !== -1) {
                                log('sentinel', mn + ' ch=' + ch +
                                    ' data=' + _bufStr(arguments[1]));
                            }
                        } catch (e) { }
                        return ov.apply(this, arguments);
                    };
                });
                log('init', 'FlutterJNI.' + mn + ' hooked');
            } catch (e2) { log('init', 'FlutterJNI.' + mn + ': ' + e2); }
        });
    } catch (e) { log('init', 'FlutterJNI: ' + e); }

    // ============ 2. MethodChannel.Result — spoof hasil checkSentinelStatus ============
    // Kotlin/Java side yang menerima callback dari channel. Sentinel native code
    // mengirim hasil lewat success(...). Hook semua MethodChannel.Result.success
    // terlalu luas — tapi dengan filter object bisa dilakukan.
    try {
        var MR = Java.use('io.flutter.plugin.common.MethodChannel$Result');
        var origSuccess = MR.success;
        MR.success.implementation = function (result) {
            // Sentinel status result umumnya boolean atau map dengan flag risk
            if (result !== null && typeof result === 'object' &&
                result.toString().indexOf('active') !== -1) {
                log('sentinel', 'Result.success: ' + result.toString() + ' → spoof inactive');
                // bila map berisi {active: true} → jangan ubah di sini; terlalu
                // riskan menyunting generic. Log saja, verdict final di bawah.
            }
            return origSuccess.call(this, result);
        };
    } catch (e) { }

    // ============ 3. Hook native Sentinel — cari lib yang handle ============
    // Dari log: checkSentinelStatus → MethodChannel → native. Kemungkinan di
    // libapp.so (Dart) atau libaf-android.so. Cari symbol berbau sentinel/rose:
    try {
        ['libapp.so', 'libaf-android.so', 'libutility.so', 'libhdc953.so'].forEach(function (name) {
            var mod = Process.findModuleByName(name);
            if (!mod) return;
            mod.enumerateExports().forEach(function (e) {
                var n = e.name.toLowerCase();
                if (n.indexOf('sentinel') !== -1 || n.indexOf('rose') !== -1 ||
                    n.indexOf('risklevel') !== -1) {
                    log('sentinel', 'symbol: ' + name + ' :: ' + e.name + ' @ ' + e.address);
                }
            });
        });
    } catch (e) { }

    // ============ 4. Java-side: cari class Sentinel & paksa notActive ============
    Java.enumerateLoadedClasses({
        onMatch: function (name) {
            var l = name.toLowerCase();
            if (l.indexOf('sentinel') !== -1 && name.indexOf('com.gojek') !== -1) {
                log('sentinel', 'class loaded: ' + name);
                try {
                    var C = Java.use(name);
                    var ms = C.class.getDeclaredMethods();
                    for (var i = 0; i < ms.length; i++) {
                        var mn = ms[i].getName();
                        var rt = ms[i].getReturnType().getName();
                        // boolean isActive / isDangerous / checkXxx → false
                        if ((mn.indexOf('isActive') !== -1 || mn.indexOf('Dangerous') !== -1 ||
                             mn.indexOf('isRooted') !== -1 || mn.indexOf('isEmulator') !== -1 ||
                             mn.indexOf('isHooked') !== -1 || mn.indexOf('isFrida') !== -1) &&
                            rt === 'boolean') {
                            (function (methodName) {
                                try {
                                    C[methodName].overloads.forEach(function (ov) {
                                        ov.implementation = function () {
                                            log('sentinel', name.split('.').pop() + '.' +
                                                methodName + ' → false');
                                            return false;
                                        };
                                    });
                                } catch (err) { }
                            })(mn);
                        }
                    }
                } catch (err) { }
            }
        },
        onComplete: function () {
            log('init', 'Sentinel class enumeration selesai');
        }
    });

    // ============ 5. Rose status (ACC source) — dari logcat ============
    // "RoseStatus.notDangerous" — kemungkinan enum Flutter. Kalau verdict datang
    // native-side, kita perlu hook di sana. Cari enum berisi notDangerous:
    try {
        Java.enumerateLoadedClasses({
            onMatch: function (name) {
                if (name.indexOf('RoseStatus') !== -1 || name.indexOf('SentinelDetection') !== -1) {
                    log('sentinel', 'found enum/class: ' + name);
                }
            },
            onComplete: function () { }
        });
    } catch (e) { }

    // ============ 6. Blok self-exit / process kill ============
    // App exit(0) rapi setelah verdict server. Tahan supaya bisa lihat
    // perilaku app dengan verdict ditolak (debugging only — app mungkin
    // tidak stabil setelah ini).
    function _stk() {
        try {
            var E = Java.use('java.lang.Exception');
            var Log = Java.use('android.util.Log');
            var s = Log.getStackTraceString(E.$new());
            var lines = s.split('\n');
            return lines.slice(0, 8).join(' | ');
        } catch (e) { return '(no stack)'; }
    }
    try {
        var Runtime = Java.use('java.lang.Runtime');
        Runtime.exit.implementation = function (code) {
            log('block', 'Runtime.exit(' + code + ') DIBLOKIR :: ' + _stk());
        };
        Runtime.halt.implementation = function (code) {
            log('block', 'Runtime.halt(' + code + ') DIBLOKIR :: ' + _stk());
        };
    } catch (e) { }
    try {
        var System = Java.use('java.lang.System');
        System.exit.implementation = function (code) {
            log('block', 'System.exit(' + code + ') DIBLOKIR :: ' + _stk());
        };
    } catch (e) { }
    // android.os.Process.killProcess / sendSignal — jalur yang dipakai
    // ActivityManager / Process.killProcess(Process.myPid())
    try {
        var AProcess = Java.use('android.os.Process');
        var myPid = AProcess.myPid();
        AProcess.killProcess.overload('int').implementation = function (pid) {
            log('block', 'Process.killProcess(' + pid + ') myPid=' + myPid + ' :: ' + _stk());
            if (pid === myPid || pid === Process.id) {
                log('block', '  → DIBLOKIR (self kill)');
                return;
            }
            return this.killProcess(pid);
        };
        AProcess.sendSignal.overload('int', 'int').implementation = function (pid, sig) {
            log('block', 'Process.sendSignal(' + pid + ',' + sig + ') :: ' + _stk());
            return this.sendSignal(pid, sig);
        };
        log('init', 'Process.killProcess/sendSignal hooked');
    } catch (e) { log('init', 'Process hooks: ' + e); }
    // kill(2) native: blok kill ke diri sendiri (SIGKILL/SIGTERM/SIGABRT)
    try {
        var killPtr = Module.findGlobalExportByName('kill');
        if (killPtr) {
            Interceptor.attach(killPtr, {
                onEnter: function (args) {
                    var pid = args[0].toInt32();
                    var sig = args[1].toInt32();
                    if (pid === Process.id && (sig === 9 || sig === 15 || sig === 6)) {
                        log('block', 'kill(self, ' + sig + ') DIBLOKIR :: ' + _stk());
                        args[1] = ptr(0); // signal 0 = no-op
                    }
                }
            });
            log('init', 'libc kill hook aktif');
        }
    } catch (e) { }

    // ============ 7. Spoof device fingerprint (emulator → fisik) ============
    // cpu_abi=x86_64, brand/model Xiaomi tapi star2qltechn mismatch. Paksa
    // Build fields ke device fisik umum.
    try {
        var Build = Java.use('android.os.Build');
        var BF = {
            DEVICE: 'star2qltechn',
            PRODUCT: 'star2qltechn',
            BRAND: 'samsung',
            MANUFACTURER: 'samsung',
            MODEL: 'SM-G975F',
            FINGERPRINT: 'samsung/star2qltechnxx/star2qltechn:10/QP1A.190711.020/G975FXXU8DTJ1:user/release-keys',
            HARDWARE: 'exynos9820',
            FLATTENED_HARDWARE: 'exynos9820'
        };
        Object.keys(BF).forEach(function (k) {
            try { Build[k].value = BF[k]; } catch (e1) { log('spoof', 'Build.' + k + ': ' + e1); }
        });
        // JANGAN ubah Build$VERSION.SDK_INT / RELEASE — device asli SDK 28 (Android 9).
        // Menaikkan SDK_INT ke 29 bikin kode app memanggil API level 29 yang tidak
        // ada di runtime → uncaught exception → Crashlytics kill app.
        log('spoof', 'Build fields → Samsung S10+ (SDK_INT dibiarkan apa adanya)');
    } catch (e) { log('spoof', 'Build: ' + e); }
    // SystemProperties — cpu_abi, houdini
    try {
        var SP = Java.use('android.os.SystemProperties');
        var spGet = SP.get.overload('java.lang.String');
        spGet.implementation = function (key) {
            var v = spGet.call(this, key);
            if (key === 'ro.product.cpu.abi' || key === 'ro.product.cpu.abi2') {
                log('spoof', key + ' ' + v + ' → arm64-v8a');
                return 'arm64-v8a';
            }
            if (key === 'ro.build.fingerprint') return 'samsung/star2qltechnxx/star2qltechn:10/QP1A.190711.020/G975FXXU8DTJ1:user/release-keys';
            if (key.indexOf('houdini') !== -1 || key.indexOf('nativebridge') !== -1) return '';
            return v;
        };
        log('spoof', 'SystemProperties.get hooked');
    } catch (e) { log('spoof', 'SystemProperties: ' + e); }
    });
}

// ============================ EXIT / WATCHDOG ============================
// Tanpa log [block]/[kill]/[crash], artinya proses dibunuh dari LUAR
// (SIGKILL dari system_server / LDPlayer APP_KILL / LMK). SIGKILL tidak bisa
// ditangkap di dalam proses — yang tertangkap hanya heartbeat yang mendadak
// berhenti dan logcat ActivityManager.
// ============================ CRASH EXCEPTION HOOKS ============================
// Dari log: proses mati karena uncaught exception -> Crashlytics ->
// RuntimeInit$KillApplicationHandler -> Process.killProcess(myPid) +
// System.exit(10). Itu sel-sel yang selama ini dibaca sebagai "dibunuh".
// Hook handler uncaught supaya stack trace exception asli kelihatan.
function hookCrash() {
    try {
        Java.perform(function () {
            function _ts(t) {
                try {
                    var SW = Java.use('java.io.StringWriter');
                    var PW = Java.use('java.io.PrintWriter');
                    var sw = SW.$new();
                    var pw = PW.$new(sw);
                    t.printStackTrace(pw);
                    pw.flush();
                    return sw.toString().split('\n').slice(0, 30).join(' | ');
                } catch (e) { return '' + t; }
            }
            try {
                var T = Java.use('java.lang.Thread');
                T.dispatchUncaughtException.overload('java.lang.Throwable').implementation = function (t) {
                    log('crashj', 'Thread.dispatchUncaughtException: ' + _ts(t));
                    return this.dispatchUncaughtException(t);
                };
            } catch (e) { log('crashj', 'Thread: ' + e); }
            try {
                var TG = Java.use('java.lang.ThreadGroup');
                TG.uncaughtException.overload('java.lang.Thread', 'java.lang.Throwable').implementation = function (th, t) {
                    log('crashj', 'ThreadGroup.uncaughtException thread=' + th.getName() + ' : ' + _ts(t));
                    return this.uncaughtException(th, t);
                };
            } catch (e) { }
            try {
                var CH = Java.use('com.google.firebase.crashlytics.internal.common.CrashlyticsUncaughtExceptionHandler');
                CH.uncaughtException.overload('java.lang.Thread', 'java.lang.Throwable').implementation = function (th, t) {
                    log('crashj', 'Crashlytics uncaught thread=' + th.getName() + ' : ' + _ts(t));
                    return this.uncaughtException(th, t);
                };
            } catch (e) { }
            try {
                var KH = Java.use('com.android.internal.os.RuntimeInit$KillApplicationHandler');
                KH.uncaughtException.overload('java.lang.Thread', 'java.lang.Throwable').implementation = function (th, t) {
                    log('crashj', 'KillApplicationHandler thread=' + th.getName() + ' : ' + _ts(t));
                    return this.uncaughtException(th, t);
                };
            } catch (e) { }
            log('init', 'crash exception hooks aktif');
        });
    } catch (e) { log('crashj', 'hookCrash: ' + e); }
}

// ============================ HIDE FRIDA FILES ============================
// Frida menulis /data/data/<pkg>/frida<random>.dex + oat/.../frida*.odex.
// libaf-android scan direktori app (suspicious_files) — rename supaya tidak
// ketemu. Dijalankan sekali saat script load.
function hideFridaFiles() {
    try {
        Java.perform(function () {
            var File = Java.use('java.io.File');
            var dirs = ['/data/data/com.gojek.gopay', '/data/user/0/com.gojek.gopay'];
            var count = 0;
            function scan(dir, depth, isTop) {
                if (depth > 4) return;
                try {
                    var f = File.$new(dir);
                    if (!f.exists()) { if (isTop) log('frida', 'dir tidak ada: ' + dir); return; }
                    var list = f.listFiles();
                    if (list === null) { if (isTop) log('frida', 'listFiles null: ' + dir); return; }
                    if (isTop) log('frida', 'list ' + dir + ' → ' + list.length + ' entries');
                    for (var i = 0; i < list.length; i++) {
                        var c = list[i];
                        var name = c.getName();
                        if (name.indexOf('frida') !== -1) {
                            try {
                                var np = c.getParent() + '/.cache' + Math.floor(Math.random() * 1000000);
                                var ok = c.renameTo(File.$new(np));
                                log('frida', 'RENAME ' + c.getAbsolutePath() + ' -> ' + np + ' : ' + ok);
                                if (ok) count++;
                            } catch (e1) { log('frida', 'rename err: ' + e1); }
                        } else if (c.isDirectory()) {
                            scan(c.getAbsolutePath(), depth + 1, false);
                        }
                    }
                } catch (e2) { if (isTop) log('frida', 'scan err ' + dir + ': ' + e2); }
            }
            dirs.forEach(function (d) { scan(d, 0, true); });
            log('init', 'hideFridaFiles selesai (' + count + ' renamed)');
        });
    } catch (e) { log('frida', 'hideFridaFiles: ' + e); }
}

var _replacedExitAddrs = {};
function hookKillDiag() {
    log('init', 'hookKillDiag start');
    try {
        log('init', 'arch=' + Process.arch + ' pageSize=' + Process.pageSize);
        Process.enumerateModules().forEach(function (m) {
            if (m.name.indexOf('libc') !== -1 || m.name.indexOf('houdini') !== -1 ||
                m.name.indexOf('libaf') !== -1 || m.name.indexOf('flutter') !== -1) {
                log('init', 'mod ' + m.name + ' base=' + m.base + ' size=' + m.size);
            }
        });
    } catch (e) { log('init', 'module scan: ' + e); }

    // 0. Java exec/finish — deteksi app yang manggil shell (am force-stop /
    //    kill -9 lewat su) atau menutup activity sendiri.
    try {
        Java.perform(function () {
            try {
                var JLog = Java.use('android.util.Log');
                var JExc = Java.use('java.lang.Exception');
                var _js = function () {
                    try {
                        return JLog.getStackTraceString(JExc.$new()).split('\n').slice(0, 6).join(' | ');
                    } catch (e) { return ''; }
                };
                var JRuntime = Java.use('java.lang.Runtime');
                JRuntime.exec.overloads.forEach(function (ov) {
                    ov.implementation = function () {
                        var cmd = '';
                        for (var i = 0; i < arguments.length; i++) {
                            cmd += (arguments[i] !== null && arguments[i] !== undefined)
                                ? arguments[i].toString() : 'null';
                            cmd += ' ';
                        }
                        log('exec', 'Runtime.exec: ' + cmd + ' :: ' + _js());
                        return ov.apply(this, arguments);
                    };
                });
                var JPB = Java.use('java.lang.ProcessBuilder');
                JPB.start.implementation = function () {
                    try { log('exec', 'ProcessBuilder.start: ' + this.command().toString() + ' :: ' + _js()); } catch (e) { }
                    return this.start();
                };
                var JAct = Java.use('android.app.Activity');
                ['finish', 'finishAffinity', 'finishAndRemoveTask'].forEach(function (mn) {
                    try {
                        JAct[mn].overloads.forEach(function (ov) {
                            ov.implementation = function () {
                                log('finish', 'Activity.' + mn + ' :: ' + _js());
                                return ov.apply(this, arguments);
                            };
                        });
                    } catch (e) { }
                });
                log('init', 'Java exec/finish hooks aktif');
            } catch (e) { log('exec', 'hooks: ' + e); }
            // installer package spoof — payload AppsFlyer membawa
            // installer_package=com.inwepo.apkinstaller (sinyal sideload).
            try {
                var APM = Java.use('android.app.ApplicationPackageManager');
                APM.getInstallerPackageName.overload('java.lang.String').implementation = function (pkg) {
                    log('spoof', 'getInstallerPackageName(' + pkg + ') → com.android.vending');
                    return 'com.android.vending';
                };
                try {
                    APM.getInstallSourceInfo.overload('java.lang.String').implementation = function (pkg) {
                        try {
                            log('spoof', 'getInstallSourceInfo(' + pkg + ') → google play');
                            var InstallSourceInfo = Java.use('android.content.pm.InstallSourceInfo');
                            return InstallSourceInfo.$new('com.android.vending', null, 'com.android.vending', null);
                        } catch (e3) {
                            log('spoof', 'getInstallSourceInfo err: ' + e3);
                            return null;
                        }
                    };
                } catch (e2) { }
                log('init', 'installer package spoof aktif');
            } catch (e) { log('spoof', 'installer: ' + e); }
        });
    } catch (e) { log('exec', 'Java.perform: ' + e); }

    // 1. libc exit/_exit/abort — self-exit lewat jalur native.
    //    Di-REPLACE (bukan attach): log + tidur, supaya proses tetap hidup
    //    walau app mau bunuh diri lewat jalur native. Kalau log ini TIDAK
    //    muncul tapi heartbeat berhenti → dibunuh dari LUAR (SIGKILL).
    try {
        var usleepPtr = Module.findGlobalExportByName('usleep');
        var usleepFn = usleepPtr ? new NativeFunction(usleepPtr, 'int', ['uint']) : null;
        ['exit', '_exit', 'abort'].forEach(function (fn) {
            var p = Module.findGlobalExportByName(fn);
            if (!p) return;
            try {
                var cbArgs = (fn === 'abort') ? [] : ['int'];
                var code = 0;
                if (fn === 'abort') {
                    Interceptor.replace(p, new NativeCallback(function () {
                        log('block', 'libc abort() DIBLOKIR — tidur');
                        if (usleepFn) { for (var i = 0; i < 600; i++) usleepFn(1000000); }
                        while (true) { if (usleepFn) usleepFn(1000000); }
                    }, 'void', []));
                } else {
                    Interceptor.replace(p, new NativeCallback(function (c) {
                        log('block', 'libc ' + fn + '(' + c + ') DIBLOKIR — tidur');
                        if (usleepFn) { for (var i = 0; i < 600; i++) usleepFn(1000000); }
                        while (true) { if (usleepFn) usleepFn(1000000); }
                    }, 'void', ['int']));
                }
                _replacedExitAddrs[p.toString()] = true;
                log('init', 'libc ' + fn + ' REPLACED');
            } catch (e2) { log('kill', fn + ' replace: ' + e2); }
        });
    } catch (e) { log('kill', 'exit hooks: ' + e); }

    // 1b. Scan semua module untuk export exit/_exit/abort lain (mis. libc arm64
    //     hasil terjemahan houdini — beda dari libc x86_64 yang sudah di-replace)
    try {
        var seenExit = {};
        Process.enumerateModules().forEach(function (m) {
            try {
                m.enumerateExports().forEach(function (e) {
                    if (e.name !== 'exit' && e.name !== '_exit' && e.name !== 'abort') return;
                    var key = e.address.toString();
                    if (seenExit[key] || _replacedExitAddrs[key]) return;
                    seenExit[key] = true;
                    try {
                        Interceptor.replace(e.address, new NativeCallback(function (c) {
                            log('block', 'mod ' + m.name + ' ' + e.name + '(' + c + ') DIBLOKIR');
                            var up = Module.findGlobalExportByName('usleep');
                            if (up) { var f = new NativeFunction(up, 'int', ['uint']); while (true) f(1000000); }
                        }, 'void', ['int']));
                        log('init', 'mod ' + m.name + ' :: ' + e.name + ' REPLACED @ ' + e.address);
                    } catch (e3) { }
                });
            } catch (e2) { }
        });
    } catch (e) { log('kill', 'module exit scan: ' + e); }

    // 2. syscall(2) langsung untuk exit_group/exit
    try {
        var syscallPtr = Module.findGlobalExportByName('syscall');
        if (syscallPtr) {
            Interceptor.attach(syscallPtr, {
                onEnter: function (args) {
                    try {
                        var nr = args[0].toInt32();
                        // arm64: exit=93, exit_group=94 ; x86_64: exit=60, exit_group=231
                        if (nr === 94 || nr === 93 || nr === 231 || nr === 60) {
                            log('kill', 'syscall(' + nr + ') exit_group/exit CALLED');
                            log('kill', Thread.backtrace(this.context, Backtracer.ACCURATE)
                                .map(function (a) { return DebugSymbol.fromAddress(a).toString(); })
                                .join(' | '));
                        }
                        // arm64: kill=129, tkill=130, tgkill=131
                        // x86_64: kill=62, tkill=200, tgkill=234
                        if (nr === 129 || nr === 130 || nr === 131 || nr === 62 || nr === 200 || nr === 234) {
                            log('kill', 'syscall(' + nr + ') kill/tgkill args=' +
                                args[1] + ',' + args[2] + ',' + args[3] + ' selfPid=' + Process.id);
                        }
                    } catch (e) { }
                }
            });
            log('init', 'syscall exit hook aktif');
        }
    } catch (e) { }

    // 2b. raise / tgkill / tkill / pthread_kill — jalur sinyal fatal
    //     (abort, SIGKILL ke diri sendiri). Signal fatal di-nol-kan.
    try {
        ['raise', 'tgkill', 'tkill', 'pthread_kill'].forEach(function (fn) {
            var p = Module.findGlobalExportByName(fn);
            if (!p) return;
            try {
                Interceptor.attach(p, {
                    onEnter: function (args) {
                        try {
                            function fatal(sig) { return sig === 9 || sig === 6 || sig === 15; }
                            if (fn === 'raise') {
                                var s = args[0].toInt32();
                                log('kill', 'libc raise(' + s + ')');
                                if (fatal(s)) args[0] = ptr(0);
                            } else if (fn === 'tgkill') {
                                var s2 = args[2].toInt32();
                                log('kill', 'libc tgkill(' + args[0].toInt32() + ',' +
                                    args[1].toInt32() + ',' + s2 + ')');
                                if (fatal(s2)) args[2] = ptr(0);
                            } else if (fn === 'tkill') {
                                var s3 = args[1].toInt32();
                                log('kill', 'libc tkill(' + args[0].toInt32() + ',' + s3 + ')');
                                if (fatal(s3)) args[1] = ptr(0);
                            } else if (fn === 'pthread_kill') {
                                var s4 = args[1].toInt32();
                                log('kill', 'libc pthread_kill(thread,' + s4 + ')');
                                if (fatal(s4)) args[1] = ptr(0);
                            }
                        } catch (e) { }
                    }
                });
                log('init', 'libc ' + fn + ' hook aktif');
            } catch (e2) { log('kill', fn + ': ' + e2); }
        });
    } catch (e) { }

    // 3. Crash handler — native crash sebelum mati
    try {
        Process.setExceptionHandler(function (detail) {
            log('crash', 'exception: ' + detail.type + ' at ' + detail.address +
                ' :: ' + detail.description);
            try {
                log('crash', Thread.backtrace(detail.context, Backtracer.ACCURATE)
                    .map(function (a) { return DebugSymbol.fromAddress(a).toString(); })
                    .join(' | '));
            } catch (e) { }
            return false;
        });
        log('init', 'exception handler aktif');
    } catch (e) { }

    // 3b. Module observer — lihat kapan libaf/libflutter/libapp muncul + arch ELF
    try {
        Process.attachModuleObserver({
            onAdded: function (m) {
                try {
                    var nm = m.name;
                    if (nm.indexOf('libaf') === -1 && nm.indexOf('libflutter') === -1 &&
                        nm.indexOf('libapp') === -1 && nm.indexOf('libhoudini') === -1) return;
                    var mach = '';
                    try { mach = '0x' + m.base.add(0x12).readU16().toString(16); } catch (e0) { }
                    log('mod', 'loaded ' + nm + ' @ ' + m.base + ' size=' + m.size + ' e_machine=' + mach);
                    try {
                        m.enumerateExports().forEach(function (e) {
                            if (e.name === 'exit' || e.name === '_exit' || e.name === 'abort' ||
                                e.name === 'system' || e.name.indexOf('sentinel') !== -1) {
                                log('mod', '  ' + nm + ' export ' + e.name + ' @ ' + e.address);
                            }
                        });
                    } catch (e1) { }
                } catch (e) { }
            },
            onRemoved: function (m) { }
        });
        log('init', 'module observer aktif');
    } catch (e) { log('mod', 'observer: ' + e); }

    // 4. Heartbeat — kalau berhenti mendadak tanpa [block]/[kill], itu external kill
    var hb = 0;
    log('hb', 'alive #0 pid=' + Process.id);
    setInterval(function () {
        hb++;
        log('hb', 'alive #' + hb + ' pid=' + Process.id);
    }, 1000);
}

/*
 * CATETAN PENTING:
 * Verdict "ditolak oleh Sentinel" kemungkinan besar bukan murni lokal —
 * log menunjukkan:
 *   [Sentinel][ConfigManager] CONFIG SOURCE: LITMUS  ← config dari SERVER
 *   [Sentinel][SignalSource][ACC] Rose status received  ← dari native check
 * Jadi even kalau semua hook Java berhasil, verdict final bisa dihitung
 * server-side dari signal yang dikirim native. Kalau setelah script ini masih
 * ditolak, opsi:
 *  1. Ganti environment: device fisik + Magisk denylist (Shamiko) — hilangkan
 *     signal houdini/seccomp/emulator di source, bukan menutup output-nya.
 *  2. Frida Gadget (bukan server): injeksi .so, tidak ada proses 'frida' di
 *     /proc, dan tidak perlu ptrace.
 *  3. Patch LdPlayer level-nya: gunakan image Android tanpa houdini (x86_64
 *     native tanpa ARM translation), karena libaf-android menandai
 *     native_bridge/houdini sebagai emulator signal.
 */

// ============================ ENTRY ============================
setImmediate(function () {
    log('init', 'GoPay all-in-one bypass + dump + sentinel — pid ' + Process.id);
    hideFridaFiles();
    setTimeout(hideFridaFiles, 1500);
    setTimeout(hideFridaFiles, 3000);
    hookNative();
    hookJava();
    hookFlutter();
    hookJavaDump();
    hookJavaSentinel();
    hookKillDiag();
    hookCrash();
});
// hookJavaSentinel membungkus body-nya dengan Java.perform — ditutup di atas
// sentinel function dibuka dengan Java.perform, ditutup dalam definisi tersebut
