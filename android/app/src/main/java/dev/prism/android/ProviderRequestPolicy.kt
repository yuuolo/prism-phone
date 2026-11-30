package dev.prism.android

import java.net.URL

internal object ProviderRequestPolicy {
    fun sameOrigin(a:URL,b:URL):Boolean =
        a.protocol.equals(b.protocol,true)&&a.host.equals(b.host,true)&&
            (if(a.port<0)a.defaultPort else a.port)==(if(b.port<0)b.defaultPort else b.port)
}
