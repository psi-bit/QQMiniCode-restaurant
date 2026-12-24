// 由 huojiujian 开源免费使用，二改请备注来源；地址 https://github.com/huojiujian2

package com.example.qqminicodecapture.util

/**
 * 客户端版本号采集与归一化。
 *
 * 背景：QQ 餐厅小程序的上报请求里会携带客户端版本信息（例如 README 里记录的
 * `20261218` 这类日期版本号）。版本号在不同上报里可能出现在 query、请求头或
 * 请求体，参数名也不统一（`ver`、`version`、`app_ver`、`client_version` 等）。
 * 本类统一从原始 HTTP 文本里提取并解析，供现有 CodeBus 流程使用。
 *
 * 设计原则（安全兜底）：
 *  - 永不抛异常：所有方法吞掉异常，缺失/异常一律返回 null，不影响抓包主流程；
 *  - 只做「提取 + 归一化」，不做任何网络/跨进程副作用；
 *  - 版本号不可识别时返回 null，调用方据此跳过上报，绝不用空串污染 UI。
 */
object ClientVersion {

    /**
     * 按优先级尝试的版本号参数名（不含 `=` 号）。
     * 前面的优先；真实上报里若版本参数另有其名，把名字加进来即可。
     */
    private val VERSION_KEYS = listOf(
        CaptureConfig.VERSION_KEY, // "ver"
        "version",
        "app_ver",
        "app_version",
        "client_version",
        "client_ver",
        "ver_code",
        "version_code"
    )

    /** 归一化后允许的最大长度，超过视为异常（防止把整段 URL 误当版本号）。 */
    private const val MAX_VERSION_LEN = 64

    /** 版本号允许的字符集：字母、数字以及常见的 `._-` 分隔符。 */
    private val VALID_VERSION_REGEX = Regex("^[A-Za-z0-9._-]{1,64}$")

    /** URL 解码的最大轮数，超过视为异常，避免死循环或异常膨胀。 */
    private const val MAX_DECODE_ROUNDS = 3

    /**
     * 从一段原始 HTTP 文本（请求行 + 请求头 + 可能的请求体）中提取版本号，
     * 归一化为统一字符串返回；缺失或异常返回 null。
     */
    fun extract(text: String?): String? {
        if (text.isNullOrEmpty()) return null
        val raw = try {
            findRaw(text)
        } catch (_: Throwable) {
            null
        } ?: return null

        return try {
            normalize(raw)
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * 兜底：从文本任意位置扫描四段版本号（如 Referer 头里的
     * `.../1.201.888.1/page-frame.html`）。不依赖参数名，作为
     * WS 帧解析之外的额外保险。
     */
    fun extractByPattern(text: String?): String? {
        if (text.isNullOrEmpty()) return null
        return try {
            Regex("""\d{1,3}\.\d{1,4}\.\d{1,4}\.\d{1,5}""").find(text)?.value
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * 从文本中查找版本号参数的原始值。
     *
     * 匹配策略对齐原版抓包工具（历史证明有效）：直接按 `key=value` 宽松匹配，
     * 不要求 `key` 前有 `?`/`&`（版本号可能出现在请求行的任意位置，未必是标准 query）。
     * 值域限定为 `[A-Za-z0-9._-]`，与版本串 `1.169.888.1` 这类四段格式一致。
     */
    private fun findRaw(text: String): String? {
        // 第一优先：宽松 `key=value`（对齐原版 `ver=([A-Za-z0-9._-]+)`，历史能抓到）
        for (key in VERSION_KEYS) {
            Regex("$key=([A-Za-z0-9._-]+)").find(text)?.let { return it.groupValues[1] }
        }
        // 第二优先：标准 URL query 参数（兼容 key 前有 ? 或 & 的场景）
        for (key in VERSION_KEYS) {
            Regex("[?&]$key=([^&# ]+)").find(text)?.let { return it.groupValues[1] }
        }
        return null
    }

    /**
     * 把原始版本号归一化为统一格式：
     *  trim → 多次 URL 解码 → 去掉控制字符 → 校验合法字符与长度。
     * 任何一步不合法都返回 null。
     */
    private fun normalize(raw: String): String? {
        var v = raw.trim()
        if (v.isEmpty()) return null

        // 版本号可能被 URL 编码（如 %2E 表示点号）；循环解码直到稳定，最多 3 轮。
        repeat(MAX_DECODE_ROUNDS) {
            val next = try {
                java.net.URLDecoder.decode(v, "UTF-8")
            } catch (_: Throwable) {
                v // 解码失败，用上一次的结果
            }
            if (next != v) {
                v = next
            }
        }
        // 归一化掉意外残留的空格与换行，避免污染 UI / 剪贴板
        v = v.trim()
        if (v.isEmpty()) return null

        // 去掉控制字符（换行、回车、制表符等），只保留可见字符
        v = v.filter { it.code >= 0x20 && it.code != 0x7F }
        if (v.isEmpty()) return null

        if (v.length > MAX_VERSION_LEN) return null
        if (!VALID_VERSION_REGEX.matches(v)) return null

        return v
    }
}
