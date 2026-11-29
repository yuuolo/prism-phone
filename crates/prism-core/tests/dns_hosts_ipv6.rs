use prism_core::{
    config::DnsConfig,
    dns::{self, wire},
};
use std::{net::IpAddr, sync::Mutex};

#[tokio::test]
async fn ipv6_only_hosts_override_is_used_only_when_ipv6_is_enabled() {
    for ipv6 in [false, true] {
        let cfg = DnsConfig {
            enable: true,
            ipv6,
            fake_ip_hosts: true,
            enhanced_mode: "fake-ip".into(),
            fake_ip_range: "198.18.0.1/16".into(),
            nameserver: vec!["https://1.1.1.1/dns-query".into()],
            fake_ip_filter: vec!["v6.test".into()],
            ..Default::default()
        };
        let hosts = vec![
            ("v6.test".into(), "2001:db8::7".into()),
            ("dual.test".into(), "2001:db8::8".into()),
            ("dual.test".into(), "192.0.2.8".into()),
        ];
        let (resolver, warnings) = dns::build(
            &cfg,
            &hosts,
            ".".as_ref(),
            Default::default(),
            &Mutex::new(None),
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        let resolver = resolver.unwrap();
        assert_eq!(
            resolver.host_override("V6.TEST."),
            ipv6.then(|| "2001:db8::7".parse::<IpAddr>().unwrap())
        );
        assert_eq!(
            resolver.host_override("dual.test"),
            Some("192.0.2.8".parse().unwrap())
        );
        let response = resolver
            .handle(&wire::query(19, "v6.test", wire::TYPE_AAAA))
            .await
            .unwrap();
        let answers = wire::answers(&response).unwrap().0;
        assert_eq!(answers.len(), usize::from(ipv6));
        if ipv6 {
            assert_eq!(answers[0].0, "2001:db8::7".parse::<IpAddr>().unwrap());
        }
    }
}
