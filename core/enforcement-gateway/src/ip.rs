//! Destination address classification (ENFORCEMENT.md §3 step "resolve").
//! Every resolved address is checked; one forbidden address blocks the request.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpClass {
    /// Routable public address.
    Public,
    /// Never allowed, not even for lab targets.
    Forbidden(&'static str),
    /// Allowed only for explicitly declared lab targets.
    LabOnly(&'static str),
}

fn v4(ip: Ipv4Addr) -> IpClass {
    let o = ip.octets();
    use IpClass::*;
    match o {
        [169, 254, 169, 254] => Forbidden("cloud metadata endpoint"),
        [169, 254, ..] => Forbidden("link-local"),
        [0, ..] => Forbidden("\"this network\" (0.0.0.0/8)"),
        [255, 255, 255, 255] => Forbidden("broadcast"),
        [a, ..] if (224..=239).contains(&a) => Forbidden("multicast"),
        [a, ..] if a >= 240 => Forbidden("reserved (240.0.0.0/4)"),
        [100, b, ..] if (64..=127).contains(&b) => Forbidden("carrier-grade NAT (100.64.0.0/10)"),
        [198, b, ..] if b == 18 || b == 19 => Forbidden("benchmarking (198.18.0.0/15)"),
        [192, 0, 0, _] => Forbidden("IETF protocol assignments (192.0.0.0/24)"),
        [127, ..] => LabOnly("loopback"),
        [10, ..] => LabOnly("private (10.0.0.0/8)"),
        [172, b, ..] if (16..=31).contains(&b) => LabOnly("private (172.16.0.0/12)"),
        [192, 168, ..] => LabOnly("private (192.168.0.0/16)"),
        _ => Public,
    }
}

fn v6(ip: Ipv6Addr) -> IpClass {
    use IpClass::*;
    if let Some(m) = ip.to_ipv4_mapped() {
        return v4(m);
    }
    let s = ip.segments();
    // NAT64 (64:ff9b::/96) and 6to4 (2002::/16) embed an IPv4 destination.
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        return v4(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            s[6] as u8,
            (s[7] >> 8) as u8,
            s[7] as u8,
        ));
    }
    if s[0] == 0x2002 {
        return v4(Ipv4Addr::new(
            (s[1] >> 8) as u8,
            s[1] as u8,
            (s[2] >> 8) as u8,
            s[2] as u8,
        ));
    }
    if ip.is_unspecified() {
        return Forbidden("unspecified (::)");
    }
    if ip.is_loopback() {
        return LabOnly("loopback (::1)");
    }
    if s == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
        return Forbidden("cloud metadata endpoint");
    }
    match s[0] {
        x if x & 0xff00 == 0xff00 => Forbidden("multicast"),
        x if x & 0xffc0 == 0xfe80 => Forbidden("link-local"),
        x if x & 0xffc0 == 0xfec0 => Forbidden("site-local (deprecated)"),
        x if x & 0xfe00 == 0xfc00 => LabOnly("unique local (fc00::/7)"),
        0 if s[1..7] == [0, 0, 0, 0, 0, 0] => Forbidden("IPv4-compatible IPv6 (deprecated)"),
        0x0100 if s[1..4] == [0, 0, 0] => Forbidden("discard-only (100::/64)"),
        0x2001 if s[1] == 0x0db8 => Forbidden("documentation (2001:db8::/32)"),
        _ => Public,
    }
}

pub fn classify(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(a) => v4(a),
        IpAddr::V6(a) => v6(a),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &str) -> IpClass {
        classify(s.parse().unwrap())
    }

    #[test]
    fn classification() {
        assert_eq!(c("203.0.113.10"), IpClass::Public);
        assert_eq!(c("2606:4700::1111"), IpClass::Public);
        for f in [
            "169.254.169.254",
            "169.254.1.1",
            "0.0.0.0",
            "100.64.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "fe80::1",
            "::",
            "fd00:ec2::254",
        ] {
            assert!(matches!(c(f), IpClass::Forbidden(_)), "{f}");
        }
        for l in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "::1",
            "fd12::1",
        ] {
            assert!(matches!(c(l), IpClass::LabOnly(_)), "{l}");
        }
        assert_eq!(c("172.32.0.1"), IpClass::Public, "just outside 172.16/12");
    }

    #[test]
    fn embedded_ipv4_is_unwrapped() {
        assert!(
            matches!(c("::ffff:127.0.0.1"), IpClass::LabOnly(_)),
            "IPv4-mapped"
        );
        assert!(matches!(c("::ffff:169.254.169.254"), IpClass::Forbidden(_)));
        assert!(
            matches!(c("64:ff9b::a9fe:a9fe"), IpClass::Forbidden(_)),
            "NAT64 to metadata"
        );
        assert!(
            matches!(c("2002:a00:1::"), IpClass::LabOnly(_)),
            "6to4 to 10.0.0.1"
        );
    }
}
