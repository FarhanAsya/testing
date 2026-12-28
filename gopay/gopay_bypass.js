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
    var fgetsPtr = Module.findExportByName(null, 'fgets');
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
    var strstrPtr = Module.findExportByName(null, 'strstr');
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

    // ---------- 3. open/fopen access ke /su binary path ----------
    ['fopen', 'open', 'openat', 'access', 'stat', 'lstat'].forEach(function (fn) {
        var ptrFn = Module.findExportByName(null, fn);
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
                    // catat fd untuk /proc/self/maps & status — nanti read() difilter
                    this.isMaps = p && (p === '/proc/self/maps' || p === '/proc/' + Process.id + '/maps');
                    this.isStatus = p && (p === '/proc/self/status' || p === '/proc/' + Process.id + '/status');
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
    var ptracePtr = Module.findExportByName(null, 'ptrace');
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
    var openPtr2 = Module.findExportByName(null, 'open');
    var openatPtr2 = Module.findExportByName(null, 'openat');
    var mapsFds = {};   // fd -> true

    function trackMapsFd(path, fd) {
        if (path === '/proc/self/maps' || path === '/proc/' + Process.id + '/maps') {
            mapsFds[fd] = true;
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

    var readPtr2 = Module.findExportByName(null, 'read');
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

// ============================ ENTRY ============================
setImmediate(function () {
    log('init', 'GoPay bypass loaded — pid ' + Process.id);
    hookNative();
    hookJava();
    hookFlutter();
});

/*
 * CATETAN:
 * - "Fiddler terbaca garbled" = body terenkripsi (Tink AES-GCM, X-AES-GCM) +
 *   sebagian gzip. Bukan masalah pinning. Setelah pinning bypass sukses,
 *   decrypt isi dengan hook Tink Aead.encrypt/decrypt:
 *     Java.use('com.google.crypto.tink.aead.Aead')
 *   atau hook native aes decrypt di libaf-android/libapp.
 * - af-android ngumpulin 100+ signal (gyroscope, sensor, installed_packages,
 *   mount_info, vpn, hook_process_found, dst) dan kirim ke server — deteksi
 *   terjadi di sisi server dari skor, bukan blok lokal. Kalau app jalan
 *   normal tapi transaksi ditolak, signal-lah yang jadi masalah.
 * - PlayIntegrity plugin dipanggil via Flutter channel — hook Java-nya hanya
 *   menangkap sisi Android, sisi Dart tidak.
 *
 * PENTING (bukti dari logcat: app exit(0) tanpa frida; dengan frida mati):
 * 1. af-android baca /proc/self/maps via open()+read() langsung — sudah
 *    ditutup oleh read() filter di atas.
 * 2. Proses frida-server TERLIHAT dari scan /proc/<pid>/cmdline — dari dalam
 *    app tidak bisa disembunyikan (beda cgroup). Solusi:
 *       cd /data/local/tmp && mv frida-server FS0 && ./FS0
 *    atau pakai nama non-frida + jalankan di port custom:
 *       ./FS0 -l 0.0.0.0:7777
 *    lalu dari PC: frida -H <ip>:7777 -f com.gojek.gopay -l gopay_bypass.js
 * 3. Frida GADGET injection (gadget .so di-load app) lebih susah dideteksi
 *    daripada frida-server karena tidak muncul sebagai proses terpisah.
 * 4. Kalau tetap exit: signal sudah terkirim sebelum hook terpasang. Spawn
 *    mode wajib, dan coba jeda hook — frida spawn sudah paling awal.
 */
