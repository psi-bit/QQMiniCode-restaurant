// 由 huojiujian 开源免费使用，二改请备注来源；地址 https://github.com/huojiujian2

package com.example.qqminicodecapture.proxy

import com.example.qqminicodecapture.util.AppLogger
import com.example.qqminicodecapture.util.CodeBus

/**
 * WebSocket 上行帧（客户端→服务器）版本号嗅探器。
 *
 * 背景（关键结论）：
 *   QQ 餐厅/农场的客户端版本号（如 1.169.888.1）不在 release.moe.qq.com 的
 *   HTTP 握手请求里 —— 握手 URL 只有 account_type/appid/account_value/token/hash_key。
 *   版本号是在 WebSocket 升级成功后，客户端上行的 protobuf 帧（CSGetAccount.req）
 *   的 body field 6（wire=2 字符串 clientVersion）里上报的。
 *
 * 因此必须解析「带掩码的上行 WS 帧」，从去掩码后的明文里提取四段版本号。
 *
 * 本类挂在 MitmTunnel 的「客户端→上游」泵上，只读不改：
 *   1) 先吞掉 HTTP 握手头（直到 \r\n\r\n），识别 WebSocket 升级
 *   2) 之后按 RFC6455 解析客户端帧 —— 客户端帧一律带 4 字节掩码（mask key），
 *      需用 mask key 解掩码后才是真实 payload
 *   3) 在解掩码后的 payload 里扫描 protobuf：
 *      - 先看帧头 field 1 的协议名，命中 CSGetAccount.req / CSLogin.req 等登录协议
 *      - 再扫描 body 里的四段版本号 \d+.\d+.\d+.\d+（客户端版本串的固定形态）
 *   4) 命中即经 CodeBus 上报，只报一次
 *
 * 依赖注入：不引用 Android 框架类，便于 JVM 单测（用真实抓包字节离线验证）。
 */
class WsUpstreamVersionSniffer(private val tag: String) {

    /** 解出客户端版本号时回调（由 MitmTunnel 转发 CodeBus 广播） */
    var onVersion: (String) -> Unit = {}

    companion object {
        // WS opcode
        private const val OP_CONT = 0x0
        private const val OP_TEXT = 0x1
        private const val OP_BINARY = 0x2
        private const val OP_CLOSE = 0x8
        private const val OP_PING = 0x9
        private const val OP_PONG = 0xA

        // 解析阶段
        private const val PH_HEAD = 0
        private const val PH_EXT = 1
        private const val PH_PAYLOAD = 2

        // 四段版本号：1.169.888.1（客户端版本串的固定形态，误报率极低）
        private val VERSION_RE = Regex("""\d{1,3}\.\d{1,4}\.\d{1,4}\.\d{1,5}""")
    }

    /** 是否已上报（避免同一连接反复广播） */
    @Volatile private var reported = false

    private val buf = java.io.ByteArrayOutputStream()
    private var httpHeadDone = false
    private var upgraded = false

    // WS 解析状态
    private var phase = PH_HEAD
    private var extNeed = 0
    private var frameOpcode = 0
    private var frameFin = true
    private var frameSkip = false
    private var payloadLen = 0L

    private var contBuf = java.io.ByteArrayOutputStream()
    private var contOpen = false
    private var contOpcode = 0

    /** 由 MitmTunnel c2u 泵逐块喂入明文数据（客户端→服务器方向）。任何异常都吞，绝不影响转发。 */
    fun feed(data: ByteArray) {
        if (reported) return
        try {
            buf.write(data)
            if (!httpHeadDone) {
                if (!tryParseHttpHead()) return
            }
            if (!upgraded) return
            pumpWs()
        } catch (_: Throwable) {
        }
    }

    private fun tryParseHttpHead(): Boolean {
        val bytes = buf.toByteArray()
        var end = -1
        var i = 0
        while (i <= bytes.size - 4) {
            if (bytes[i] == 0x0d.toByte() && bytes[i + 1] == 0x0a.toByte() &&
                bytes[i + 2] == 0x0d.toByte() && bytes[i + 3] == 0x0a.toByte()
            ) { end = i + 4; break }
            i++
        }
        if (end < 0) {
            if (bytes.size > 65536) httpHeadDone = true
            return false
        }
        val head = String(bytes, 0, end, Charsets.ISO_8859_1)
        httpHeadDone = true
        // 上行方向：客户端发出的握手是 GET ... Upgrade: websocket
        // 注意：Upgrade 头冒号后可能跟空格/制表符，用显式字符类 [ \t] 匹配，避免 \s 转义问题
        upgraded = head.startsWith("GET ") &&
            Regex("(?i)upgrade:[ \\t]*websocket", RegexOption.MULTILINE).containsMatchIn(head)
        val rest = bytes.copyOfRange(end, bytes.size)
        buf.reset()
        if (upgraded) {
            if (rest.isNotEmpty()) buf.write(rest)
        }
        return true
    }

    // ------------------------------------------------------------------ WS 帧（上行，带掩码）

    private fun pumpWs() {
        while (true) {
            val avail = buf.size()
            when (phase) {
                PH_HEAD -> {
                    if (avail < 2) return
                    val raw = buf.toByteArray()
                    val b0 = raw[0].toInt() and 0xFF
                    val b1 = raw[1].toInt() and 0xFF
                    frameFin = (b0 and 0x80) != 0
                    val rsv = b0 and 0x70
                    frameOpcode = b0 and 0x0F
                    val masked = (b1 and 0x80) != 0
                    val len7 = (b1 and 0x7F).toLong()
                    // 客户端帧必须带掩码（RFC6455）；无掩码视为协议异常，保守停嗅探
                    frameSkip = rsv != 0 || !masked
                    take(2)
                    when {
                        len7 < 126 -> { payloadLen = len7; phase = PH_PAYLOAD }
                        len7 == 126L -> { extNeed = 2; phase = PH_EXT }
                        else -> { extNeed = 8; phase = PH_EXT }
                    }
                }
                PH_EXT -> {
                    if (avail < extNeed) return
                    val ext = take(extNeed)
                    var v = 0L
                    for (b in ext) v = (v shl 8) or (b.toLong() and 0xFF)
                    payloadLen = v
                    phase = PH_PAYLOAD
                }
                PH_PAYLOAD -> {
                    // 掩码固定 4 字节 + payload
                    val need = payloadLen + 4
                    if (payloadLen == 0L) {
                        phase = PH_HEAD
                        continue
                    }
                    if (payloadLen > Int.MAX_VALUE) { phase = PH_HEAD; return }
                    if (avail < need) return
                    val mask = take(4)
                    val payload = take(payloadLen.toInt())
                    phase = PH_HEAD
                    val unmasked = unmask(payload, mask)
                    onFrameComplete(unmasked)
                }
            }
        }
    }

    private fun unmask(payload: ByteArray, mask: ByteArray): ByteArray {
        val out = ByteArray(payload.size)
        for (i in payload.indices) {
            out[i] = (payload[i].toInt() xor (mask[i % 4].toInt() and 0xFF)).toByte()
        }
        return out
    }

    private fun onFrameComplete(payload: ByteArray) {
        if (frameSkip) return
        when (frameOpcode) {
            OP_TEXT, OP_BINARY -> {
                if (frameFin) {
                    handleMessage(payload)
                } else {
                    contBuf.reset()
                    contBuf.write(payload)
                    contOpcode = frameOpcode
                    contOpen = true
                }
            }
            OP_CONT -> {
                if (contOpen) {
                    contBuf.write(payload)
                    if (frameFin) {
                        val full = contBuf.toByteArray()
                        contBuf.reset()
                        contOpen = false
                        handleMessage(full)
                    }
                }
            }
            else -> { /* 控制帧忽略 */ }
        }
    }

    private fun handleMessage(payload: ByteArray) {
        try {
            // 直接扫四段版本号：protobuf wire=2 字符串字段是原始字节，版本串以 ASCII 明文出现，
            // 四段版本号形态独特、误报率极低，不依赖 method 名判断（method 解析可能因帧结构变化失效）。
            val version = scanVersion(payload)
            if (version != null) {
                val method = scanMethodName(payload)
                AppLogger.i(tag, ">>> 上行 WS 帧捕获 clientVersion: $version (method=$method)")
                reported = true
                try { onVersion(version) } catch (_: Throwable) {}
            }
        } catch (_: Throwable) {
        }
    }

    /**
     * 极简 protobuf 扫描：在字节流里找 method 名字符串。
     * 帧结构：4 字节 headLen + 4 字节 bodyLen + head(protobuf: field1=method 名) + body。
     * 这里不严谨解析 headLen，直接扫描 ASCII 字符串 `Xxx.yyy` 形态作为候选 method。
     */
    private fun scanMethodName(payload: ByteArray): String? {
        if (payload.size < 12) return null
        return try {
            val headLen = readUInt32LE(payload, 0)
            val offset = 12 + headLen
            if (offset > payload.size) return null
            scanMethodFrom(payload, 12, minOf(offset, payload.size))
        } catch (_: Throwable) {
            // 帧头解析失败：退化为整帧扫描
            scanMethodFrom(payload, 0, payload.size)
        }
    }

    private fun scanMethodFrom(data: ByteArray, from: Int, to: Int): String? {
        val sb = StringBuilder()
        var i = from
        while (i < to) {
            val c = data[i].toInt() and 0xFF
            if (c >= 0x20 && c < 0x7F) {
                sb.append(c.toChar())
            } else {
                if (sb.length >= 4 && sb.contains('.')) {
                    val s = sb.toString()
                    if (s.matches(Regex("[A-Za-z][A-Za-z0-9_.]*"))) return s
                }
                sb.setLength(0)
            }
            i++
        }
        return null
    }

    private fun scanVersion(payload: ByteArray): String? {
        // protobuf 的 wire=2 字符串字段是原始字节，版本串以 ASCII 明文出现
        val text = String(payload, Charsets.ISO_8859_1)
        return VERSION_RE.find(text)?.value
    }

    private fun readUInt32LE(data: ByteArray, off: Int): Int {
        return (data[off].toInt() and 0xFF) or
            ((data[off + 1].toInt() and 0xFF) shl 8) or
            ((data[off + 2].toInt() and 0xFF) shl 16) or
            ((data[off + 3].toInt() and 0xFF) shl 24)
    }

    private fun take(n: Int): ByteArray {
        val bytes = buf.toByteArray()
        val out = bytes.copyOfRange(0, n)
        val rest = bytes.size - n
        buf.reset()
        if (rest > 0) buf.write(bytes, n, rest)
        return out
    }
}
