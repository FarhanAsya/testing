/**
 * GoPay — Sentinel bypass (tambahan, load setelah gopay_bypass.js)
 *
 * Dari logcat: Sentinel = SDK anti-fraud GoPay sendiri, jalan di FLUTTER side
 * (log "flutter: [Sentinel]...") dengan tiga signal source:
 *   - DM  (device manager?)  → checkSentinelStatus via MethodChannel
 *   - ACC (accessibility)    → RoseStatus
 *   - CALL (call detection)
 * Hasil evaluasi → popup "ditolak" / app exit.
 *
 * Konfigurasi dari server (log):
 *   blockedScreens=[login_flow, edit_profile, pin_flow, pin_sdk_flow, social_group_chat]
 *   secureFlagEnabled=true
 *
 * Strategi: Sentinel verdict ditentukan native-side via MethodChannel
 * ("checkSentinelStatus", Rose status). Hook channel-nya → paksa "safe".
 *
 * Pemakaian:
 *   frida -U -f com.gojek.gopay -l gopay_bypass.js -l gopay_sentinel.js
 */

'use strict';

function log(tag, msg) { console.log('[' + tag + '] ' + msg); }

Java.perform(function () {

    // ============ 1. Hook semua MethodChannel Flutter → native ============
    // Sentinel dipanggil via io.flutter.embedding.engine.dart.DartMessenger /
    // FlutterJNI. Cara paling umum: hook FlutterJNI.handlePlatformMessage +
    // MethodChannel.Result agar verdict bisa dimanipulasi.
    try {
        var FlutterJNI = Java.use('io.flutter.embedding.engine.FlutterJNI');
        // Log semua channel message untuk identifikasi nama channel Sentinel
        FlutterJNI.handlePlatformMessage.overload(
            'java.lang.String', 'java.nio.ByteBuffer', 'int', 'long'
        ).implementation = function (channel, message, replyId, mainThreadPostId) {
            if (channel && (channel.indexOf('Sentinel') !== -1 ||
                            channel.indexOf('sentinel') !== -1)) {
                log('sentinel', 'platformMessage channel=' + channel);
            }
            return this.handlePlatformMessage(channel, message, replyId, mainThreadPostId);
        };
        log('init', 'FlutterJNI.handlePlatformMessage hooked');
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

});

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
