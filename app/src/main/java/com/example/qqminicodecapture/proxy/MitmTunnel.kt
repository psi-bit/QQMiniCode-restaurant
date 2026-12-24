// 由 huojiujian 开源免费使用，二改请备注来源；地址 https://github.com/huojiujian2

package com.example.qqminicodecapture.proxy

import com.example.qqminicodecapture.crypto.CertBuilder
import com.example.qqminicodecapture.util.AppLogger
import com.example.qqminicodecapture.util.ClientVersion
import com.example.qqminicodecapture.util.CodeBus
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

/**
 * MITM 隧道（完整双向 TLS 桥）。
 *
 *             ┌─────────────┐ 伪造证书   ┌──────────────┐
 *   QQ 客户端 ─┤  serverEngine ├◄──────────┤  本类         │
 *             └─────────────┘           └──────┬───────┘
 *                                             │ 解密后的明文
 *                                             ▼
 *             ┌───────────────┐ 信任上游   ┌──────────────┐
 *   真实服务器 ─┤ upstreamEngine ├◄──────────┤  本类         │
 *             └───────────────┘           └──────────────┘
 *
 * 流程：
 *  1. 用 CA 给目标域名动态签发叶子证书
 *  2. 与 QQ 客户端完成 TLS 握手（客户端看到的是我们签的证书）
 *  3. 读取首个 HTTP 请求头，提取 ?code=xxx 并推送到 UI
 *  4. 与真实服务器再建一条 TLS 连接，把请求原样发出
 *  5. 之后两个方向全程透传（QQ 使用不受影响）
 */
class MitmTunnel(
    private val clientSocket: Socket,
    private val initialClientNet: ByteArray,
    private val host: String,
    private val port: Int,
    private val caCert: X509Certificate,
    private val caKey: PrivateKey,
    private val protect: (Socket) -> Unit
) {

    companion object {
        private const val TAG = "MitmTunnel"

        /** 信任所有证书的上游 SSLContext（我们只做转发，不做校验） */
        private val trustAllContext: SSLContext by lazy {
            SSLContext.getInstance("TLS").apply {
                init(null, arrayOf(object : X509TrustManager {
                    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
                }), null)
            }
        }
    }

    private var upstreamSocket: Socket? = null
    private val bothClosed = AtomicBoolean(false)

    fun run() {
        try {
            // ---- 1. 动态叶子证书（带缓存，见 CertBuilder）----
            val (leafCert, leafKey) = CertBuilder.issueLeaf(host, caCert, caKey)

            // ---- 2. 与客户端握手 ----
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                setKeyEntry("leaf", leafKey, CharArray(0), arrayOf(leafCert, caCert))
            }
            kmf.init(ks, CharArray(0))
            val serverCtx = SSLContext.getInstance("TLS").apply {
                init(kmf.keyManagers, null, null)
            }
            val serverEngine = serverCtx.createSSLEngine().apply {
                useClientMode = false
            }

            val clientEndpoint = TlsEndpoint(
                "client", serverEngine,
                clientSocket.getInputStream(), clientSocket.getOutputStream()
            )
            clientEndpoint.handshake(initialClientNet)
            AppLogger.i(TAG, "客户端 TLS 握手成功: $host")

            // ---- 3. 读首个请求头并提取 code ----
            val firstRequest = readRequestHead(clientEndpoint)
            if (firstRequest != null) {
                val text = String(firstRequest, Charsets.ISO_8859_1)
                text.lineSequence().firstOrNull { it.isNotEmpty() }?.let { line ->
                    AppLogger.i(TAG, "请求行: ${line.take(200)}")
                }
                extractAndReportFields(text)
            }

            // ---- 4. 连接真实服务器并握手 ----
            val upstream = Socket().apply { tcpNoDelay = true }
            upstreamSocket = upstream
            protect(upstream)
            upstream.connect(InetSocketAddress(host, port), 15000)

            val upstreamEngine = trustAllContext.createSSLEngine(host, port).apply {
                useClientMode = true
            }
            val upstreamEndpoint = TlsEndpoint(
                "upstream", upstreamEngine,
                upstream.getInputStream(), upstream.getOutputStream()
            )
            upstreamEndpoint.handshake(ByteArray(0))
            AppLogger.i(TAG, "上游 TLS 握手成功: $host")

            // ---- 5. 首个请求发给上游 ----
            if (firstRequest != null && firstRequest.isNotEmpty()) {
                upstreamEndpoint.writeApp(firstRequest)
            }

            // ---- 6. 双向透传 ----
            // 版本号在 WebSocket 升级后的上行 protobuf 帧里（CSLogin.req 的 body field 7），
            // 不在 HTTP 握手明文里。c2u 方向挂上行 WS 帧嗅探器，解掩码后扫四段版本号。
            val versionSniffer = WsUpstreamVersionSniffer("VersionSniffer").apply {
                onVersion = { ver -> CodeBus.broadcastVersion(ver) }
            }
            // 首个请求（GET ... Upgrade: websocket 握手）已被 readRequestHead 单独读走，
            // 必须一并喂给嗅探器，否则嗅探器看不到 HTTP 头、无法识别 WS 升级。
            if (firstRequest != null && firstRequest.isNotEmpty()) {
                versionSniffer.feed(firstRequest)
            }
            val t1 = Thread({ pump(clientEndpoint, upstreamEndpoint, versionSniffer) }, "mitm-c2u").apply {
                isDaemon = true
            }
            val t2 = Thread({ pump(upstreamEndpoint, clientEndpoint, null) }, "mitm-u2c").apply {
                isDaemon = true
            }
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        } catch (t: Throwable) {
            AppLogger.w(TAG, "MITM 会话结束($host): ${t.message ?: t.javaClass.simpleName}")
        } finally {
            closeBoth()
        }
    }

    /**
     * 读取首个 HTTP 请求：直到出现空行（\r\n\r\n）为止；
     * 读到的内容（含请求行 + 全部请求头）原样转发给上游。
     */
    private fun readRequestHead(ep: TlsEndpoint): ByteArray? {
        val buf = StringBuilder()
        val raw = java.io.ByteArrayOutputStream()
        val tmp = ByteArray(8 * 1024)
        try {
            while (raw.size() < 64 * 1024) {
                val chunk = ep.readApp() ?: break
                raw.write(chunk)
                buf.append(String(chunk, Charsets.ISO_8859_1))
                if (buf.indexOf("\r\n\r\n") >= 0) break
            }
        } catch (_: Throwable) {
            // 读一半断开：能拿多少算多少
        }
        return if (raw.size() > 0) raw.toByteArray() else null
    }

    private fun extractAndReportFields(text: String) {
        val requestLine = text.lineSequence().firstOrNull { it.isNotEmpty() }?.take(800)
        if (requestLine != null) AppLogger.i(TAG, "首个请求行: $requestLine")

        val token = findParam(text, "token") ?: ""
        val accountValue = findParam(text, "account_value") ?: ""
        val hashKey = findParam(text, "hash_key") ?: ""
        // 版本号：优先 ver= 参数，兜底从 Referer 头等位置扫四段版本号
        val version = ClientVersion.extract(text) ?: ClientVersion.extractByPattern(text)

        if (token.isNotEmpty()) AppLogger.i(TAG, ">>> 捕获 token: $token")
        if (accountValue.isNotEmpty()) AppLogger.i(TAG, ">>> 捕获 account_value: $accountValue")
        if (hashKey.isNotEmpty()) AppLogger.i(TAG, ">>> 捕获 hash_key: $hashKey")
        if (version != null) AppLogger.i(TAG, ">>> 捕获 version: $version")

        if (version != null) CodeBus.broadcastVersion(version)

        if (token.isEmpty() && accountValue.isEmpty() && hashKey.isEmpty()) {
            AppLogger.w(TAG, "首个请求里没找到 token/account_value/hash_key；看上面的“首个请求行”确认参数名")
            return
        }
        CodeBus.broadcastFields(token, accountValue, hashKey)
    }

    /** 先按 URL query 参数取，取不到再宽松匹配请求头/请求体。 */
    private fun findParam(text: String, key: String): String? {
        Regex("[?&]$key=([^& ]+)").find(text)?.let { return it.groupValues[1] }
        Regex("(?:^|[^A-Za-z0-9_])$key=([A-Za-z0-9._~%+/=-]+)").find(text)?.let {
            return it.groupValues[1]
        }
        return null
    }

    /** 单向泵：解密一端 → 加密发往另一端；sniffer 非空时把明文喂给嗅探器（c2u） */
    private fun pump(from: TlsEndpoint, to: TlsEndpoint, sniffer: WsUpstreamVersionSniffer?) {
        try {
            while (true) {
                val chunk = from.readApp() ?: break
                if (sniffer != null) sniffer.feed(chunk)
                to.writeApp(chunk)
            }
        } catch (_: Throwable) {
        } finally {
            from.shutdownOutput()
            closeBoth()   // 任一方向结束即整条会话结束（QQ 会自动重连）
        }
    }

    private fun closeBoth() {
        if (bothClosed.compareAndSet(false, true)) {
            try { clientSocket.close() } catch (_: Throwable) {}
            try { upstreamSocket?.close() } catch (_: Throwable) {}
        }
    }
}