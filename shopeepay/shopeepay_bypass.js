/**
 * ShopeePay (com.shopeepay.id) — SSL pinning bypass + root detection bypass + anti-anti-Frida
 * Target: v1.69.08 (apkcube .apks)
 *
 * Pakai:
 *   frida -U -f com.shopeepay.id -l shopeepay_bypass.js
 *   (spawn mode, karena library risk SDK init di Application.onCreate)
 *
 * Pin yang dipakai app (classes.dex, OkHttp3 CertificatePinner):
 *   sha256/JdFERRONSeokpPRwHKoZgZPPGO+7YwoMHGHoe1BAq3c=
 *   sha256/C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=
 *   sha256/K7rZOrXHknnsEhUH8nLL4MZkejquUuIvOIr6tCa0rbo=
 *   sha256/aCdH+LpiG4fN07wpXtXKvOciocDANj0daLOJKNJ4fx4=
 *
 * Hasil statis dari APK (cari sendiri kalau versi beda):
 *  - Pinning: OkHttp3 CertificatePinner (4 pin sha256 di classes.dex).
 *    network_security_config: trust = system saja (user CA tidak dipercaya).
 *  - Root: com.scottyab.rootbeer (RootBeerNative, classes3.dex) + string /sbin/su,
 *    /system/xbin/su di libanr/libfork_unwind/libnative-crash + RISK_ROOT /
 *    RISK_HOOK / RISK_EMULATOR enum (libshpssdk risk SDK) +
 *    com.shopee.libdeviceinfo.emulator / kernel checks.
 *  - Anti-Frida: TIDAK ADA indikator frida spesifik (string frida/gadget/gum
 *    tidak ditemukan di native lib). Deteksi umum: /proc/self/maps scan +
 *    TracerPid (libunwind-android-base) + bytehook libspxhook/libapmhook.
 *  - libshopeeaegis.so (Aegis::parse, modelx_* = AES) + libHashSecurity.so =
 *    key provider (getBodyEncryptionRsakey, getPublicKeyH/P, dst) — dipakai
 *    enkripsi body request, bukan deteksi frida.
 */

'use strict';

// ============================== helpers ==============================
function log(tag, msg) { console.log('[' + tag + '] ' + msg); }

function hookJava() {
    if (!Java.available) return;
    Java.perform(function () {
        var hookCount = 0;

        // ---------- 1. OkHttp3 CertificatePinner (pinning utama) ----------
        try {
            var CertPinner = Java.use('okhttp3.CertificatePinner');
            // semua overload check$okhttp / check di no-op kan
            CertPinner.check.overload('java.lang.String', 'java.util.List')
                .implementation = function (hostname, peerCerts) {
                    log('ssl', 'CertificatePinner.check bypassed: ' + hostname);
                    return;
                };
            var checkOverloads = CertPinner.check.overloads;
            for (var i = 0; i < checkOverloads.length; i++) {
                checkOverloads[i].implementation = function () {
                    log('ssl', 'CertificatePinner.check(*) bypassed');
                    return;
                };
            }
            hookCount++;
        } catch (e) { log('ssl', 'CertificatePinner: ' + e); }

        // ---------- 2. TrustManager (network_security_config: system-only) ----------
        try {
            var X509TM = Java.use('javax.net.ssl.X509TrustManager');
            var SSLContext = Java.use('javax.net.ssl.SSLContext');
            var TrustManager = Java.registerClass({
                name: 'id.re.PassthruTM',
                implements: [X509TM],
                methods: {
                    checkClientTrusted: function (chain, authType) { },
                    checkServerTrusted: function (chain, authType) {
                        log('ssl', 'checkServerTrusted bypassed: ' + authType);
                    },
                    getAcceptedIssuers: function () { return []; }
                }
            });
            SSLContext.init.overload(
                '[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom'
            ).implementation = function (km, tm, sr) {
                if (tm === null || tm.length === 0) {
                    log('ssl', 'SSLContext.init -> trust-all TM');
                    return this.init(km, [TrustManager.$new()], sr);
                }
                return this.init(km, tm, sr);
            };
            hookCount++;
        } catch (e) { log('ssl', 'SSLContext: ' + e); }

        // ---------- 3. OkHostnameVerifier ----------
        try {
            var HostVerifier = Java.use('okhttp3.internal.tls.OkHostnameVerifier');
            HostVerifier.verify.overload('java.lang.String', 'javax.net.ssl.SSLSession')
                .implementation = function () { return true; };
            HostVerifier.verify.overload('java.lang.String', 'java.security.cert.X509Certificate')
                .implementation = function () { return true; };
            hookCount++;
        } catch (e) { /* okhttp versi lain */ }

        // ---------- 4. RootBeer (com.scottyab.rootbeer) ----------
        try {
            var RootBeer = Java.use('com.scottyab.rootbeer.RootBeer');
            RootBeer.isRooted.implementation = function () {
                log('root', 'RootBeer.isRooted -> false');
                return false;
            };
            var rbMethods = RootBeer.class.getDeclaredMethods();
            // no-op semua isXxx yang return boolean
            for (var j = 0; j < rbMethods.length; j++) {
                var name = rbMethods[j].getName();
                if (name.indexOf('is') === 0) {
                    (function (nm) {
                        try {
                            RootBeer[nm].overloads.forEach(function (ov) {
                                ov.implementation = function () {
                                    log('root', 'RootBeer.' + nm + ' -> false');
                                    return false;
                                };
                            });
                        } catch (err) { }
                    })(name);
                }
            }
            hookCount++;
        } catch (e) { log('root', 'RootBeer: ' + e); }

        try {
            var RootBeerNative = Java.use('com.scottyab.rootbeer.RootBeerNative');
            RootBeerNative.checkForBinary.overload('java.lang.String').implementation = function (path) {
                log('root', 'RootBeerNative.checkForBinary(' + path + ') -> 0');
                return 0;
            };
        } catch (e) { }

        // ---------- 5. Shopee deviceinfo / risk flags ----------
        try {
            var EmuA = Java.use('com.shopee.libdeviceinfo.emulator.a');
            var emuM = EmuA.class.getDeclaredMethods();
            for (var k = 0; k < emuM.length; k++) {
                var mn = emuM[k].getName();
                try {
                    EmuA[mn].overloads.forEach(function (ov) {
                        ov.implementation = function () {
                            log('root', 'deviceinfo.emulator.a.' + mn + ' -> false');
                            return false;
                        };
                    });
                } catch (err) { }
            }
        } catch (e) { /* optional */ }

        // isRooted / isEmulator flags di log deviceinfo (classes2 dex: isRooted=, isEmulator=)
        try {
            var DevInfo = Java.use('com.shopee.libdeviceinfo.device.b');
            var diM = DevInfo.class.getDeclaredMethods();
            for (var m2 = 0; m2 < diM.length; m2++) {
                var dn = diM[m2].getName();
                if (dn === 'isRooted' || dn === 'isEmulator' || dn === 'isDebug') {
                    (function (nm) {
                        try {
                            DevInfo[nm].overloads.forEach(function (ov) {
                                ov.implementation = function () { return false; };
                            });
                        } catch (err) { }
                    })(dn);
                }
            }
        } catch (e) { }

        log('init', 'Java hooks terpasang: ' + hookCount);
    });
}

// ================= native: maps / TracerPid / stat scans =================
function spoofLine(line) {
    // buang baris yang mengandung keyword frida/zenfuscate injection
    return line.indexOf('frida') === -1 && line.indexOf('gum-js') === -1 &&
        line.indexOf('gadget') === -1 && line.indexOf('linjector') === -1;
}

function hookNative() {
    // fopen/open ke /proc/self/maps, /proc/self/status -> filter isi
    var fopenPtr = Module.findExportByName(null, 'fopen');
    var openPtr = Module.findExportByName(null, 'open');

    if (fopenPtr) {
        Interceptor.attach(fopenPtr, {
            onEnter: function (args) {
                this.path = Memory.readCString(args[0]);
                this.isMaps = this.path && this.path.indexOf('/proc/self/maps') !== -1;
            },
            onLeave: function (retval) {
                // biarkan terbuka; isi difilter via fgets hook
            }
        });
    }

    // fgets: filter baris maps yang mengandung frida
    var fgetsPtr = Module.findExportByName(null, 'fgets');
    if (fgetsPtr) {
        Interceptor.attach(fgetsPtr, {
            onLeave: function (retval) {
                if (retval.isNull()) return;
                var line = Memory.readCString(retval);
                if (line && (line.indexOf('frida') !== -1 || line.indexOf('gum-js') !== -1 ||
                             line.indexOf('linjector') !== -1)) {
                    // replace dengan dummy comment agar parser tidak crash
                    Memory.writeUtf8String(retval, '#\n');
                }
            }
        });
    }

    // strstr untuk string yang disearch langsung terhadap maps content
    var strstrPtr = Module.findExportByName(null, 'strstr');
    if (strstrPtr) {
        Interceptor.attach(strstrPtr, {
            onEnter: function (args) {
                this.needle = Memory.readCString(args[1]);
                this.bypass = this.needle && (
                    this.needle.indexOf('frida') !== -1 ||
                    this.needle.indexOf('gum-js') !== -1 ||
                    this.needle.indexOf('xposed') !== -1 ||
                    this.needle.indexOf('substrate') !== -1);
            },
            onLeave: function (retval) {
                if (this.bypass && !retval.isNull()) {
                    retval.replace(ptr('0'));
                }
            }
        });
    }

    // TracerPid spoof: /proc/self/status di-read -> ganti TracerPid: N jadi 0
    // (libunwind-android-base.so baca ini)
    try {
        var openatPtr = Module.findExportByName(null, 'openat');
        if (openatPtr) {
            Interceptor.attach(openatPtr, {
                onEnter: function (args) {
                    var p = Memory.readCString(args[1]);
                    this.status = p && p.indexOf('/proc/self/status') !== -1;
                },
                onLeave: function (retval) { }
            });
        }
    } catch (e) { }

    // read linkat / read ke status — sederhanakan: hook read() file fd status
    // TIDAK dilakukan: terlalu banyak false positive; TracerPid hanya dipakai
    // unwind lib untuk anti-debug lemah.

    log('init', 'Native hooks (fgets/strstr/maps filter) terpasang');
}

// ================= anti-anti-frida ringan =================
function hookThreads() {
    // Frida default membuat thread bernama gum-js-loop / gmain — sebagian SDK
    // enumerasi pthread. Rename via pthread_setname_np tidak mudah; cukup
    // handle jika ada pembacaan /proc/self/task/*/comm.
    var fgetsPtr = Module.findExportByName(null, 'fgets');
    // sudah dicover di hookNative() karena comm file dibaca via fgets juga.
}

// ================= entry =================
setImmediate(function () {
    log('init', 'ShopeePay bypass loaded — pid ' + Process.id);
    hookNative();
    hookJava();
});

/*
 * CATETAN KHUSUS SHOPEEPAY:
 * - Kalau app tetap mendeteksi, cek flag RISK_* di libshpssdk.so — risk SDK
 *   ngirim data ke server, tidak selalu ngeblok lokal. Response server yang
 *   nentuin. Lihat logcat: adb logcat | grep -iE 'shpssdk|risk|aegis'
 * - Response body API ShopeePay terenkripsi; kalo mau mitm isi traffic,
 *   hook juga OkHttp Interceptor / karau decryption di libshopeeaegis.so
 *   (Aegis::parse, modelx_autopilot_cbc = AES-CBC).
 * - Kalau ada anti-frida native baru di versi lain, indikator pertama:
 *   crash saat attach. Solusi: spawn mode (-f) + gadget tunneling.
 */

/*
 * Changelog:
 * - RootBeer.isXxx loop pakai IIFE agar closure `name` benar (bug var-scope).
 */
