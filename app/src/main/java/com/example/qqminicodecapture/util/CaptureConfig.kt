// 二改自 huojiujian 的 QQMiniCode-gid（https://github.com/huojiujian2），二改请保留来源声明。

package com.example.qqminicodecapture.util

/**
 * 抓包目标配置。
 *
 * 改这里即可切换目标域名 / 端口 / 候选参数名，不必再翻代理代码。
 * 默认值针对 release.moe.qq.com；跑一次后看日志里的“首个请求行”，
 * 如果 code 参数不叫 code/js_code/ticket/token，把真实参数名加进 EXTRACT_KEYS。
 */
object CaptureConfig {
    /** 只对这个域名做 MITM，其它域名原样透传。 */
    const val TARGET_HOST = "release.moe.qq.com"

    /** 只处理这些端口上的 TLS 流量；18815 是 release.moe.qq.com 实际使用的端口。 */
    val TARGET_PORTS = setOf(443, 18815)

    /** 按优先级尝试提取的参数名；第一个长度达标的作为 code 上报。 */
    val EXTRACT_KEYS = listOf("code", "js_code", "jscode", "ticket", "token")

    /** 版本号首选参数名，由 ClientVersion 按优先级提取，单独上报，不当作 code。 */
    const val VERSION_KEY = "ver"

    /** code 最小长度，低于此值视为误报。 */
    const val MIN_CODE_LENGTH = 8
}
