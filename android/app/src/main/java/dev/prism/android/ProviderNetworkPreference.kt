package dev.prism.android

/** Android 8 VPN capabilities can omit the underlying transport. Never use the
 * arbitrary allNetworks order to prefer cellular over an equally healthy LAN. */
internal object ProviderNetworkPreference {
    fun score(validated:Boolean,matchesVpn:Boolean,wifi:Boolean,ethernet:Boolean):Int =
        (if(matchesVpn)80 else 0)+(if(validated)40 else 0)+(if(ethernet)3 else if(wifi)2 else 1)
}
