package dev.prism.android

object CoreBridge {
    init { System.loadLibrary("prism_android") }
    @JvmStatic external fun importProfile(raw: String): String
    @JvmStatic external fun previewDocument(raw: String): String
    @JvmStatic external fun documentControl(raw: String): String
    @JvmStatic external fun runtimeControl(raw: String): String
    @JvmStatic external fun testGroup(raw: String): String
    @JvmStatic external fun providerDownload(raw: String): String
    @JvmStatic external fun validateSession(session: String): String
    @JvmStatic external fun routing(request: String): String
    @JvmStatic external fun geodata(request: String): String
    @JvmStatic external fun resetAdStats(session: String): String
    @JvmStatic external fun validateChain(chain: String): String
    @JvmStatic external fun validateDns(dns: String): String
    @JvmStatic external fun start(fd: Int, session: String, home: String, service: PrismVpnService): String
    @JvmStatic external fun stop()
    @JvmStatic external fun stopAndTraffic(): String
    @JvmStatic external fun status(): String
    @JvmStatic external fun networkChanged()
    @JvmStatic external fun probe(): String
    @JvmStatic external fun connections(query: String): String
    @JvmStatic external fun closeConnection(request: String): String
    @JvmStatic external fun traffic(): String
    @JvmStatic external fun diagnose(request: String): String
    @JvmStatic external fun proxyControl(request: String): String
}
