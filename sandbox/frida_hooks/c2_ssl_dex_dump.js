/*
 * ADHIKSHA v1.1 — Offline Dynamic Android Analysis Frida Hook Script
 *
 * Attach inside an isolated --profile dynamic (redroid + mitmproxy sinkhole) container ONLY:
 *   frida -U -f <target.package> -l /opt/frida_hooks/c2_ssl_dex_dump.js --no-pause
 *
 * Captures:
 *   1. SSL/TLS certificate-pinning bypass (TrustManagerImpl + OkHttp3 CertificatePinner)
 *   2. Dynamic DEX loading (InMemoryDexClassLoader / DexClassLoader)
 *   3. Network egress attempts (java.net.URL + OkHttpClient)
 *   4. SMS OTP interception / exfil (SmsManager.sendTextMessage)
 *   5. Payload decryption buffers (javax.crypto.Cipher.doFinal)
 */

"use strict";

function emitEvent(category, payload) {
  send({
    ts: new Date().toISOString(),
    category: category,
    payload: payload,
  });
}

function bytesToHexPreview(bytes, maxLen) {
  if (!bytes) return "";
  var limit = Math.min(bytes.length, maxLen || 64);
  var out = [];
  for (var i = 0; i < limit; i++) {
    out.push(("0" + (bytes[i] & 0xff).toString(16)).slice(-2));
  }
  return out.join("");
}

Java.perform(function () {
  emitEvent("init", { status: "frida_hooks_loaded" });

  // 1a. Bypass Android Conscrypt TrustManagerImpl SSL verification (isolated lab only)
  try {
    var TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");
    if (TrustManagerImpl.verifyChain) {
      TrustManagerImpl.verifyChain.implementation = function (
        untrustedChain,
        trustAnchorChain,
        host,
        clientAuth,
        ocspData,
        tlsSctData
      ) {
        emitEvent("ssl_bypass", { target: "TrustManagerImpl.verifyChain", host: String(host) });
        return untrustedChain;
      };
    }
    if (TrustManagerImpl.checkTrustedRecursive) {
      TrustManagerImpl.checkTrustedRecursive.implementation = function () {
        emitEvent("ssl_bypass", { target: "TrustManagerImpl.checkTrustedRecursive" });
        return Java.use("java.util.ArrayList").$new();
      };
    }
  } catch (e) {
    emitEvent("hook_skip", { target: "TrustManagerImpl", reason: String(e) });
  }

  // 1b. Bypass OkHttp3 CertificatePinner
  try {
    var CertPinner = Java.use("okhttp3.CertificatePinner");
    CertPinner.check.overload("java.lang.String", "java.util.List").implementation = function (
      hostname,
      peerCertificates
    ) {
      emitEvent("ssl_bypass", { target: "okhttp3.CertificatePinner.check", host: String(hostname) });
    };
  } catch (e) {
    emitEvent("hook_skip", { target: "okhttp3.CertificatePinner", reason: String(e) });
  }

  // 2a. Monitor InMemoryDexClassLoader (packer/dropper runtime DEX unpacking)
  try {
    var InMemDex = Java.use("dalvik.system.InMemoryDexClassLoader");
    InMemDex.$init.overload("java.nio.ByteBuffer", "java.lang.ClassLoader").implementation = function (
      dexBuffer,
      parent
    ) {
      var remaining = dexBuffer ? dexBuffer.remaining() : 0;
      emitEvent("dex_load", {
        loader: "InMemoryDexClassLoader",
        size_bytes: remaining,
      });
      return this.$init(dexBuffer, parent);
    };
    InMemDex.$init.overload("[Ljava.nio.ByteBuffer;", "java.lang.ClassLoader").implementation = function (
      dexBuffers,
      parent
    ) {
      var sizes = [];
      if (dexBuffers) {
        for (var i = 0; i < dexBuffers.length; i++) {
          sizes.push(dexBuffers[i] ? dexBuffers[i].remaining() : 0);
        }
      }
      emitEvent("dex_load", {
        loader: "InMemoryDexClassLoader[]",
        sizes_bytes: sizes,
      });
      return this.$init(dexBuffers, parent);
    };
  } catch (e) {
    emitEvent("hook_skip", { target: "InMemoryDexClassLoader", reason: String(e) });
  }

  // 2b. Monitor DexClassLoader (second-stage dropped DEX/APK/JAR paths)
  try {
    var DexCL = Java.use("dalvik.system.DexClassLoader");
    DexCL.$init.overload(
      "java.lang.String",
      "java.lang.String",
      "java.lang.String",
      "java.lang.ClassLoader"
    ).implementation = function (dexPath, optDir, libSearchPath, parent) {
      emitEvent("dex_load", {
        loader: "DexClassLoader",
        dex_path: String(dexPath),
        optimized_dir: optDir ? String(optDir) : null,
      });
      return this.$init(dexPath, optDir, libSearchPath, parent);
    };
  } catch (e) {
    emitEvent("hook_skip", { target: "DexClassLoader", reason: String(e) });
  }

  // 3a. Capture java.net.URL creation
  try {
    var URL = Java.use("java.net.URL");
    URL.$init.overload("java.lang.String").implementation = function (spec) {
      emitEvent("network_url", { source: "java.net.URL", url: String(spec) });
      return this.$init(spec);
    };
  } catch (e) {
    emitEvent("hook_skip", { target: "java.net.URL", reason: String(e) });
  }

  // 3b. Capture OkHttpClient newCall(Request)
  try {
    var OkHttpClient = Java.use("okhttp3.OkHttpClient");
    OkHttpClient.newCall.implementation = function (request) {
      try {
        emitEvent("network_okhttp", {
          method: String(request.method()),
          url: String(request.url().toString()),
        });
      } catch (_) {
        // ignore inspection error and still forward request
      }
      return this.newCall(request);
    };
  } catch (e) {
    emitEvent("hook_skip", { target: "okhttp3.OkHttpClient", reason: String(e) });
  }

  // 4. Capture SmsManager.sendTextMessage
  try {
    var SmsManager = Java.use("android.telephony.SmsManager");
    SmsManager.sendTextMessage.overload(
      "java.lang.String",
      "java.lang.String",
      "java.lang.String",
      "android.app.PendingIntent",
      "android.app.PendingIntent"
    ).implementation = function (dest, sc, text, sentIntent, deliveryIntent) {
      emitEvent("sms_send", {
        destination: String(dest),
        service_center: sc ? String(sc) : null,
        body_length: text ? String(text).length : 0,
      });
      return this.sendTextMessage(dest, sc, text, sentIntent, deliveryIntent);
    };
  } catch (e) {
    emitEvent("hook_skip", { target: "SmsManager.sendTextMessage", reason: String(e) });
  }

  // 5. Capture javax.crypto.Cipher.doFinal (hex preview capped at 64 bytes)
  try {
    var Cipher = Java.use("javax.crypto.Cipher");
    Cipher.doFinal.overload("[B").implementation = function (input) {
      var out = this.doFinal(input);
      emitEvent("crypto_cipher", {
        algorithm: String(this.getAlgorithm()),
        in_len: input ? input.length : 0,
        out_len: out ? out.length : 0,
        out_hex_preview: bytesToHexPreview(out, 64),
      });
      return out;
    };
  } catch (e) {
    emitEvent("hook_skip", { target: "javax.crypto.Cipher.doFinal", reason: String(e) });
  }
});
