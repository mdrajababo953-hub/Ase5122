package com.example.network

import android.util.Base64
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.Certificate
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.CertificatePinner
import okhttp3.ConnectionSpec
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject

data class VercelVerifyResult(
  val ok: Boolean,
  val normalizedUrl: String = "",
  val certPinsCsv: String = "",
  val masterKeyReady: Boolean = false,
  val requestPassConfigured: Boolean = false,
  val message: String = "",
)

data class VercelSealResult(
  val ok: Boolean,
  val sealedVaultBlob: String = "",
  val vaultVersion: Long = 0L,
  val savedToFirestore: Boolean = false,
  val message: String = "",
)

data class VercelUnlockResult(
  val ok: Boolean,
  val secret: String = "",
  val errorCode: String = "",
  val message: String = "",
  val deviceBlocked: Boolean = false,
)

object VercelApiClient {

  private const val MIN_SUPPORTED_VERSION_CODE = 5
  private const val GCM_IV_LEN = 12
  private const val GCM_TAG_BITS = 128
  private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
  private val secureRandom = SecureRandom()

  fun normalizeVercelEndpoint(rawUrl: String): String {
    val trimmed = rawUrl.trim()
    if (trimmed.isEmpty()) return ""
    val withScheme = when {
      trimmed.startsWith("https://", ignoreCase = true) -> trimmed
      trimmed.startsWith("http://", ignoreCase = true) -> "https://" + trimmed.substring(7)
      else -> "https://$trimmed"
    }
    return try {
      val uri = URI(withScheme)
      if (!uri.scheme.equals("https", ignoreCase = true)) return ""
      val host = uri.host?.trim()?.lowercase().orEmpty()
      if (host.isEmpty() || !host.contains('.') || isDisallowedHost(host)) return ""
      val rawPath = uri.path?.trim().orEmpty()
      val finalPath = when {
        rawPath.isEmpty() || rawPath == "/" -> "/api/v5"
        rawPath.endsWith("/") -> rawPath.dropLast(1)
        else -> rawPath
      }
      val portSuffix = if (uri.port != -1 && uri.port != 443) ":${uri.port}" else ""
      "https://$host$portSuffix$finalPath"
    } catch (_: Throwable) {
      ""
    }
  }

  private fun isDisallowedHost(host: String): Boolean {
    val clean = host.removePrefix("[").removeSuffix("]").lowercase()
    if (clean == "localhost" || clean.endsWith(".local") || clean.endsWith(".internal") || clean.endsWith(".localhost")) {
      return true
    }
    if (clean == "::1" || clean.startsWith("fe80:") || clean.startsWith("fc") || clean.startsWith("fd")) {
      return true
    }
    val ipv4 = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""").matchEntire(clean)
    if (ipv4 != null) {
      val a = ipv4.groupValues[1].toIntOrNull() ?: return true
      val b = ipv4.groupValues[2].toIntOrNull() ?: return true
      if (a == 0 || a == 10 || a == 127) return true
      if (a == 169 && b == 254) return true
      if (a == 172 && b in 16..31) return true
      if (a == 192 && b == 168) return true
    }
    return false
  }

  fun extractHost(endpointUrl: String): String {
    return try {
      URI(endpointUrl).host?.trim()?.lowercase().orEmpty()
    } catch (_: Throwable) {
      ""
    }
  }

  fun parsePinsList(certPinsCsv: String): List<String> {
    return certPinsCsv.split(',')
      .map { it.trim() }
      .filter { it.startsWith("sha256/") && it.length >= 50 }
      .distinct()
  }

  fun buildPinnedClient(host: String, certPinsCsv: String): OkHttpClient {
    val pins = parsePinsList(certPinsCsv)
    val builder = OkHttpClient.Builder()
      .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
      .connectTimeout(12, TimeUnit.SECONDS)
      .readTimeout(18, TimeUnit.SECONDS)
      .writeTimeout(12, TimeUnit.SECONDS)
      .followRedirects(false)
      .followSslRedirects(false)

    if (host.isNotBlank() && pins.isNotEmpty()) {
      val pinner = CertificatePinner.Builder().apply {
        for (pin in pins) {
          add(host, pin)
        }
      }.build()
      builder.certificatePinner(pinner)
    }
    return builder.build()
  }

  fun extractPinsCsv(certificates: List<Certificate>): String {
    if (certificates.isEmpty()) return ""
    return certificates.take(3)
      .mapNotNull { cert ->
        runCatching { CertificatePinner.pin(cert) }.getOrNull()
      }
      .distinct()
      .joinToString(",")
  }

  fun generateNonceHex(numBytes: Int = 16): String {
    val bytes = ByteArray(numBytes.coerceIn(8, 32))
    secureRandom.nextBytes(bytes)
    return bytes.joinToString("") { "%02x".format(it) }
  }

  fun hmacSha256Hex(secret: String, message: String): String {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(secret.toByteArray(Charsets.UTF_8), "HmacSHA256"))
    val digest = mac.doFinal(message.toByteArray(Charsets.UTF_8))
    return digest.joinToString("") { "%02x".format(it) }
  }

  fun sha256Hex(input: String): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
    return digest.joinToString("") { "%02x".format(it) }
  }

  fun constantTimeEquals(a: String, b: String): Boolean {
    val ab = a.toByteArray(Charsets.UTF_8)
    val bb = b.toByteArray(Charsets.UTF_8)
    return MessageDigest.isEqual(ab, bb)
  }

  fun deriveEphemeralResponseKey(
    hmacSecret: String,
    nonce: String,
    ts: Long,
    deviceId: String,
  ): ByteArray {
    val material = "ARIYAN_V5_RESP|$hmacSecret|$nonce|$ts|$deviceId"
    return MessageDigest.getInstance("SHA-256").digest(material.toByteArray(Charsets.UTF_8))
  }

  fun encryptEphemeralEnvelope(
    keyBytes: ByteArray,
    plaintext: String,
    aad: String,
  ): Triple<String, String, String> {
    val iv = ByteArray(GCM_IV_LEN)
    secureRandom.nextBytes(iv)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
    cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
    val out = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
    val ct = out.copyOfRange(0, out.size - 16)
    val tag = out.copyOfRange(out.size - 16, out.size)
    return Triple(
      Base64.encodeToString(iv, Base64.NO_WRAP),
      Base64.encodeToString(ct, Base64.NO_WRAP),
      Base64.encodeToString(tag, Base64.NO_WRAP),
    )
  }

  fun decryptEphemeralEnvelope(
    keyBytes: ByteArray,
    ivB64: String,
    ctB64: String,
    tagB64: String,
    aad: String,
  ): String? {
    return try {
      val iv = Base64.decode(ivB64, Base64.NO_WRAP)
      val ct = Base64.decode(ctB64, Base64.NO_WRAP)
      val tag = Base64.decode(tagB64, Base64.NO_WRAP)
      if (iv.size != GCM_IV_LEN || tag.size != 16 || ct.isEmpty()) return null
      val combined = ByteArray(ct.size + tag.size)
      System.arraycopy(ct, 0, combined, 0, ct.size)
      System.arraycopy(tag, 0, combined, ct.size, tag.size)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
      cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
      val plain = cipher.doFinal(combined)
      val text = String(plain, Charsets.UTF_8)
      plain.fill(0)
      text
    } catch (_: Throwable) {
      null
    }
  }

  suspend fun verifyAndPinEndpoint(
    rawUrl: String,
    hmacSecret: String,
    adminSecret: String,
    requestPass: String,
  ): VercelVerifyResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    if (endpoint.isBlank()) {
      return@withContext VercelVerifyResult(ok = false, message = "সঠিক Vercel HTTPS URL দিন।")
    }
    if (hmacSecret.trim().length < 16 || adminSecret.trim().length < 12) {
      return@withContext VercelVerifyResult(
        ok = false,
        message = "HMAC Secret (১৬+ অক্ষর) এবং Admin Secret (১২+ অক্ষর) আগে দিন।",
      )
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val cleanHmac = hmacSecret.trim()
    val cleanAdmin = adminSecret.trim()
    val cleanReqPass = requestPass.trim()
    val adminDigest = sha256Hex("ARIYAN_V5_ADMIN|$cleanAdmin")
    val reqPassDigest = sha256Hex("ARIYAN_V5_REQ|$cleanReqPass")
    val canonical = "V5_VERIFY|$ts|$nonce|$adminDigest|$reqPassDigest"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    val bodyJson = JSONObject().apply {
      put("op", "verify")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("adminDigest", adminDigest)
      put("requestPassDigest", reqPassDigest)
    }.toString()

    val client = buildPinnedClient(host, "")
    val request = Request.Builder()
      .url("$endpoint?op=verify")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()

    try {
      client.newCall(request).execute().use { resp ->
        val pinsCsv = extractPinsCsv(resp.handshake?.peerCertificates.orEmpty())
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
        if (!resp.isSuccessful || json == null) {
          val rawErr = json?.optString("error")?.takeIf { it.isNotBlank() }.orEmpty()
          val errCode = json?.optString("code").orEmpty()
          val errMsg = when {
            resp.code == 404 ->
              "Vercel-এ /api/v5 পাওয়া যায়নি (HTTP 404)। ফাইলটি আপনার প্রজেক্টের 'api/v5.js' ফোল্ডারে রেখে Redeploy করুন।"
            json == null && (resp.code == 401 || resp.code == 403) ->
              "Vercel Deployment Protection বা SSO Auth চালু আছে (HTTP ${resp.code})। Vercel Settings -> Deployment Protection বন্ধ করুন।"
            resp.code == 405 ->
              "এই লিংকটি Serverless Function হিসেবে চলছে না (HTTP 405)। 'api/v5.js' ও 'vercel.json' ঠিকভাবে ডিপ্লয় করুন।"
            resp.code == 503 || rawErr.contains("incomplete", ignoreCase = true) ->
              "এই লিংকে পুরানো বা Secret-বিহীন api/v5.js চালু আছে। উপর থেকে নতুন 'Save / Copy api/v5.js' নিয়ে Vercel-এ আপলোড করুন, তারপর Verify দিন।"
            errCode == "EXPIRED_NONCE" ->
              "ফোনের ঘড়ি (Date/Time) ৯০ সেকেন্ডের বেশি অমিল। ফোনের Settings -> Date & Time 'Automatic' করে আবার Verify দিন।"
            resp.code == 401 || resp.code == 403 ->
              "এই Vercel লিংকের api/v5.js-এর সাথে অ্যাপের Hidden Passport মেলেনি ($rawErr)। উপর থেকে নতুন 'Save / Copy api/v5.js' নিয়ে Vercel-এ Redeploy করুন।"
            else ->
              rawErr.ifBlank { "Vercel server error (HTTP ${resp.code})" }
          }
          return@withContext VercelVerifyResult(ok = false, message = errMsg)
        }
        val okFlag = json.optBoolean("ok", false)
        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val masterReady = json.optBoolean("masterKeyReady", false)
        val reqPassOk = json.optBoolean("requestPassMatched", false)
        val respSig = json.optString("sig")
        val expectedRespSig = hmacSha256Hex(
          cleanHmac,
          "V5_VERIFY_RESP|$serverTs|$echoNonce|$masterReady|$reqPassOk",
        )
        if (!okFlag || echoNonce != nonce || !constantTimeEquals(respSig, expectedRespSig)) {
          return@withContext VercelVerifyResult(
            ok = false,
            message = "Vercel response signature বা Hidden Passport HMAC মেলেনি। নতুন api/v5.js ডিপ্লয় করে আবার চেষ্টা করুন।",
          )
        }
        if (!masterReady) {
          return@withContext VercelVerifyResult(
            ok = false,
            message = "Vercel এ ARIYAN_VAULT_MASTER_KEY পরিবেশ ভ্যারিয়েবল সেট করা নেই।",
          )
        }
        if (!reqPassOk) {
          return@withContext VercelVerifyResult(
            ok = false,
            message = "Vercel এ ARIYAN_REQUEST_PASS অ্যাপের Request Password এর সাথে মেলেনি।",
          )
        }
        if (pinsCsv.isBlank()) {
          return@withContext VercelVerifyResult(
            ok = false,
            message = "TLS certificate pin সংগ্রহ করা যায়নি।",
          )
        }
        VercelVerifyResult(
          ok = true,
          normalizedUrl = endpoint,
          certPinsCsv = pinsCsv,
          masterKeyReady = true,
          requestPassConfigured = true,
          message = "Vercel API ভেরিফাই ও TLS Pin সফলভাবে সম্পন্ন হয়েছে!",
        )
      }
    } catch (t: Throwable) {
      val detail = t.message?.takeIf { it.isNotBlank() }?.take(120) ?: t.javaClass.simpleName
      VercelVerifyResult(
        ok = false,
        message = "Vercel সার্ভারের সাথে সংযোগ ব্যর্থ ($detail)।",
      )
    }
  }

  suspend fun sealVaultViaVercel(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    adminSecret: String,
    freePass: String,
    vipPass: String,
    vaultVersion: Long,
  ): VercelSealResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    if (endpoint.isBlank()) {
      return@withContext VercelSealResult(ok = false, message = "Vercel URL সেট করা নেই।")
    }
    val cleanHmac = hmacSecret.trim()
    val cleanAdmin = adminSecret.trim()
    if (cleanHmac.length < 16 || cleanAdmin.length < 12) {
      return@withContext VercelSealResult(ok = false, message = "HMAC Secret বা Admin Secret সঠিক নয়।")
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val adminDigest = sha256Hex("ARIYAN_V5_ADMIN|$cleanAdmin")
    val canonical = "V5_SEAL|$ts|$nonce|$adminDigest|$vaultVersion"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    // Encrypt admin payload for transit using SHA-256(hmac + adminSecret + nonce + ts)
    val transportKey = MessageDigest.getInstance("SHA-256")
      .digest("ARIYAN_V5_SEAL_REQ|$cleanHmac|$cleanAdmin|$nonce|$ts".toByteArray(Charsets.UTF_8))
    val plainPayload = JSONObject().apply {
      put("freePass", freePass)
      put("vipPass", vipPass)
      put("vaultVersion", vaultVersion)
    }.toString()
    val (ivB64, ctB64, tagB64) = encryptEphemeralEnvelope(
      keyBytes = transportKey,
      plaintext = plainPayload,
      aad = "$nonce|$ts|SEAL",
    )

    val bodyJson = JSONObject().apply {
      put("op", "seal-vault")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("vaultVersion", vaultVersion)
      put("adminDigest", adminDigest)
      put("iv", ivB64)
      put("ct", ctB64)
      put("tag", tagB64)
    }.toString()

    val client = buildPinnedClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=seal-vault")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()

    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
        if (!resp.isSuccessful || json == null) {
          val err = json?.optString("error")?.takeIf { it.isNotBlank() } ?: "Seal failed (${resp.code})"
          return@withContext VercelSealResult(ok = false, message = err)
        }
        val okFlag = json.optBoolean("ok", false)
        val echoNonce = json.optString("nonce")
        val sealedBlob = json.optString("sealedVaultBlob")
        val savedFirestore = json.optBoolean("savedToFirestore", false)
        val respVersion = json.optLong("vaultVersion", vaultVersion)
        val respSig = json.optString("sig")
        val expectedSig = hmacSha256Hex(
          cleanHmac,
          "V5_SEAL_RESP|$echoNonce|$respVersion|${sha256Hex(sealedBlob)}",
        )
        if (!okFlag || echoNonce != nonce || sealedBlob.isBlank() || !constantTimeEquals(respSig, expectedSig)) {
          return@withContext VercelSealResult(ok = false, message = "Vercel vault seal signature যাচাই ব্যর্থ।")
        }
        VercelSealResult(
          ok = true,
          sealedVaultBlob = sealedBlob,
          vaultVersion = respVersion,
          savedToFirestore = savedFirestore,
          message = "Vercel Master Key দিয়ে পাসওয়ার্ড এনক্রিপ্ট সম্পন্ন।",
        )
      }
    } catch (t: Throwable) {
      val detail = t.message?.takeIf { it.isNotBlank() }?.take(120) ?: t.javaClass.simpleName
      VercelSealResult(ok = false, message = "Vercel seal ত্রুটি ($detail)।")
    }
  }

  suspend fun requestRuntimeUnlock(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    requestPass: String,
    deviceId: String,
    deviceName: String,
    mode: String,
    vipKeyId: String,
    apkCertSha256: String,
    integrityToken: String,
    sealedVaultBlob: String,
  ): VercelUnlockResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    if (endpoint.isBlank()) {
      return@withContext VercelUnlockResult(ok = false, errorCode = "NO_ENDPOINT", message = "Vercel API endpoint নেই।")
    }
    val pins = parsePinsList(certPinsCsv)
    if (pins.isEmpty()) {
      return@withContext VercelUnlockResult(ok = false, errorCode = "NO_PIN", message = "Vercel TLS pin যাচাইকৃত নয়।")
    }
    val cleanHmac = hmacSecret.trim()
    val cleanReqPass = requestPass.trim()
    if (cleanHmac.length < 16 || cleanReqPass.isEmpty()) {
      return@withContext VercelUnlockResult(ok = false, errorCode = "NO_CRED", message = "API Request credentials অনুপস্থিত।")
    }

    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val cleanMode = mode.trim().uppercase()
    val cleanVipKey = vipKeyId.trim()
    val canonical = "V5_UNLOCK|$ts|$nonce|$deviceId|$cleanMode|$cleanVipKey|$apkCertSha256|$cleanReqPass"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    val bodyJson = JSONObject().apply {
      put("op", "unlock")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("deviceId", deviceId)
      put("deviceName", deviceName.take(64))
      put("mode", cleanMode)
      put("vipKeyId", cleanVipKey)
      put("requestPass", cleanReqPass)
      put("apkCertSha256", apkCertSha256)
      put("integrityToken", integrityToken)
      if (sealedVaultBlob.isNotBlank()) {
        put("sealedVaultBlob", sealedVaultBlob)
      }
    }.toString()

    val client = buildPinnedClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=unlock")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()

    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
          ?: return@withContext VercelUnlockResult(ok = false, errorCode = "BAD_JSON", message = "অবৈধ সার্ভার রেসপন্স।")

        val blocked = json.optBoolean("blocked", false)
        if (blocked) {
          return@withContext VercelUnlockResult(
            ok = false,
            errorCode = "DEVICE_BLOCKED",
            message = json.optString("error", "Device blocked by server."),
            deviceBlocked = true,
          )
        }
        if (!resp.isSuccessful || !json.optBoolean("ok", false)) {
          return@withContext VercelUnlockResult(
            ok = false,
            errorCode = json.optString("code", "HTTP_${resp.code}"),
            message = json.optString("error", "Unlock denied (${resp.code})"),
          )
        }

        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val ivB64 = json.optString("iv")
        val ctB64 = json.optString("ct")
        val tagB64 = json.optString("tag")
        val respSig = json.optString("sig")

        val expectedSig = hmacSha256Hex(
          cleanHmac,
          "V5_UNLOCK_RESP|$serverTs|$echoNonce|$deviceId|$cleanMode|$ivB64|$ctB64|$tagB64",
        )
        if (echoNonce != nonce || !constantTimeEquals(respSig, expectedSig)) {
          return@withContext VercelUnlockResult(
            ok = false,
            errorCode = "SIG_MISMATCH",
            message = "সার্ভার স্বাক্ষর মেলেনি!",
          )
        }

        val ephKey = deriveEphemeralResponseKey(cleanHmac, nonce, ts, deviceId)
        val plain = decryptEphemeralEnvelope(
          keyBytes = ephKey,
          ivB64 = ivB64,
          ctB64 = ctB64,
          tagB64 = tagB64,
          aad = "$nonce|$ts|$deviceId|$cleanMode",
        )
        ephKey.fill(0)

        if (plain.isNullOrEmpty()) {
          return@withContext VercelUnlockResult(
            ok = false,
            errorCode = "DECRYPT_FAIL",
            message = "পাসওয়ার্ড ডিক্রিপ্ট ব্যর্থ।",
          )
        }
        VercelUnlockResult(ok = true, secret = plain)
      }
    } catch (t: Throwable) {
      val detail = t.message?.takeIf { it.isNotBlank() }?.take(120) ?: t.javaClass.simpleName
      VercelUnlockResult(
        ok = false,
        errorCode = "NETWORK_FAIL",
        message = "Vercel সার্ভারের সাথে সংযোগ ব্যর্থ ($detail)।",
      )
    }
  }
}
