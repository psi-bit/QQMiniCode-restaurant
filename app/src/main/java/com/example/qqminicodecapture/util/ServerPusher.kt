// 由 huojiujian 开源免费使用，二改请备注来源；地址 https://github.com/huojiujian2

package com.example.qqminicodecapture.util

import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets

/**
 * 把抓到的凭证推送到 qq-restaurant-bot 服务器。
 *
 * 服务器端对应接口：POST {baseUrl}/api/app/push
 * 鉴权：请求头 x-app-token = 会话令牌（16 位纯字母）
 * 请求体：token / account_value / hash_key / version（版本号可选）
 *
 * 服务器负责自动命名并创建游戏账号；autoStart=true 时建号后自动上线。
 */
object ServerPusher {

    /** 推送结果：success 或错误信息 */
    data class Result(val ok: Boolean, val message: String, val started: Boolean = false)

    /**
     * 推送三值 + 版本号到服务器。
     * @param baseUrl 服务器地址，如 http://82.156.230.73:3010/（末尾斜杠可选）
     * @param appToken 会话令牌
     * @param token / accountValue / hashKey / version 抓到的凭证
     */
    fun push(
        baseUrl: String,
        appToken: String,
        token: String,
        accountValue: String,
        hashKey: String,
        version: String
    ): Result {
        val endpoint = normalizeEndpoint(baseUrl)
        if (endpoint == null) return Result(false, "服务器地址格式不对，需以 http:// 或 https:// 开头")
        if (appToken.isBlank()) return Result(false, "请填写会话令牌")
        if (token.isEmpty() || accountValue.isEmpty() || hashKey.isEmpty()) {
            return Result(false, "凭证不完整：请先抓包获取 token / account_value / hash_key")
        }

        val body = buildJson(token, accountValue, hashKey, version)

        return try {
            val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 10_000
                readTimeout = 15_000
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setRequestProperty("x-app-token", appToken.trim())
                setRequestProperty("Accept", "application/json")
            }
            conn.outputStream.use { os ->
                OutputStreamWriter(os, StandardCharsets.UTF_8).use { it.write(body) }
            }

            val code = conn.responseCode
            val text = readResponse(conn)
            val resp = parseJson(text)
            if (code in 200..299 && resp["ok"] == true) {
                val started = resp["started"] == true
                val msg = resp["message"] as? String ?: "已推送"
                Result(true, if (started) "$msg（已自动上线）" else msg, started)
            } else {
                val msg = (resp["message"] as? String) ?: "服务器返回 $code"
                Result(false, "推送失败：$msg")
            }
        } catch (t: Throwable) {
            Result(false, "推送失败：${t.message ?: t.javaClass.simpleName}")
        }
    }

    /** 把 baseUrl 规整为 {scheme}://host:port/api/app/push */
    private fun normalizeEndpoint(baseUrl: String): String? {
        var u = baseUrl.trim()
        if (u.isEmpty()) return null
        if (!u.startsWith("http://") && !u.startsWith("https://")) return null
        if (!u.endsWith("/")) u += "/"
        return u + "api/app/push"
    }

    private fun buildJson(token: String, accountValue: String, hashKey: String, version: String): String {
        val sb = StringBuilder()
        sb.append("{")
        sb.append("\"token\":\"").append(escape(token)).append("\",")
        sb.append("\"account_value\":\"").append(escape(accountValue)).append("\",")
        sb.append("\"hash_key\":\"").append(escape(hashKey)).append("\"")
        if (version.isNotEmpty()) {
            sb.append(",\"version\":\"").append(escape(version)).append("\"")
        }
        sb.append(",\"autoStart\":true")
        sb.append("}")
        return sb.toString()
    }

    private fun escape(s: String): String {
        return s.replace("\\", "\\\\").replace("\"", "\\\"")
    }

    private fun readResponse(conn: HttpURLConnection): String {
        return try {
            conn.inputStream.use { it.readBytes().toString(StandardCharsets.UTF_8) }
        } catch (_: Throwable) {
            conn.errorStream?.use { it.readBytes().toString(StandardCharsets.UTF_8) } ?: ""
        }
    }

    /** 极简 JSON 解析：只取顶层字符串/布尔值，够用即可，不引第三方库 */
    private fun parseJson(text: String): Map<String, Any?> {
        val out = mutableMapOf<String, Any?>()
        if (text.isEmpty()) return out
        try {
            // 顶层对象的 key:value，值支持字符串/布尔/数字
            val trimmed = text.trim()
            if (!trimmed.startsWith("{")) return out
            val inner = trimmed.substring(1, trimmed.length - 1)
            // 逐个 key 提取（键名不含冒号/引号嵌套）
            val keyRe = Regex("\"([a-zA-Z0-9_]+)\"\\s*:")
            keyRe.findAll(inner).forEach { m ->
                val key = m.groupValues[1]
                val valStart = m.range.last + 1
                val c = if (valStart < inner.length) inner[valStart] else ' '
                val value: Any? = when (c) {
                    '"' -> {
                        val end = inner.indexOf('"', valStart + 1)
                        if (end < 0) null else inner.substring(valStart + 1, end)
                    }
                    't' -> if (inner.startsWith("true", valStart)) true else null
                    'f' -> if (inner.startsWith("false", valStart)) false else null
                    else -> {
                        val end = inner.indexOfFirst { it == ',' || it == '}' }.let { if (it < 0) inner.length else it }
                        inner.substring(valStart, end).trim().toIntOrNull()
                            ?: inner.substring(valStart, end).trim().toDoubleOrNull()
                    }
                }
                out[key] = value
            }
        } catch (_: Throwable) {
        }
        return out
    }
}
