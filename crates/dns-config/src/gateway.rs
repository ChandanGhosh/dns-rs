//! Discovery of the default gateway used for built-in local namespaces.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Return the default gateways visible to this process.
///
/// Linux exposes the kernel routing table through `procfs`; other platforms
/// return no gateways, which makes local namespaces fail closed instead of
/// leaking a query to a public resolver.
#[must_use]
pub fn default_gateways() -> Vec<IpAddr> {
    gateways_from_tables(
        fs::read_to_string("/proc/net/route").ok().as_deref(),
        fs::read_to_string("/proc/net/ipv6_route").ok().as_deref(),
    )
}

fn gateways_from_tables(ipv4_table: Option<&str>, ipv6_table: Option<&str>) -> Vec<IpAddr> {
    let mut gateways = Vec::with_capacity(2);
    if let Some(gateway) = ipv4_table.and_then(parse_ipv4_route_table) {
        gateways.push(gateway);
    }
    if let Some(gateway) = ipv6_table.and_then(parse_ipv6_route_table) {
        gateways.push(gateway);
    }
    gateways
}

fn parse_ipv4_route_table(table: &str) -> Option<IpAddr> {
    table.lines().skip(1).find_map(|line| {
        let mut fields = line.split_whitespace();
        let _interface = fields.next()?;
        let destination = fields.next()?;
        let gateway = fields.next()?;
        let _flags = fields.next()?;
        let _references = fields.next()?;
        let _uses = fields.next()?;
        let _metric = fields.next()?;
        let mask = fields.next()?;
        if destination != "00000000" || mask != "00000000" {
            return None;
        }
        let encoded = u32::from_str_radix(gateway, 16).ok()?;
        let address = Ipv4Addr::from(encoded.to_le_bytes());
        (address != Ipv4Addr::UNSPECIFIED).then_some(IpAddr::V4(address))
    })
}

fn parse_ipv6_route_table(table: &str) -> Option<IpAddr> {
    table.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let destination = fields.next()?;
        let prefix = fields.next()?;
        let _source = fields.next()?;
        let _source_prefix = fields.next()?;
        let gateway = fields.next()?;
        if prefix != "00" || !destination.bytes().all(|byte| byte == b'0') {
            return None;
        }
        let address = Ipv6Addr::from(parse_ipv6_hex(gateway)?);
        (address != Ipv6Addr::UNSPECIFIED).then_some(IpAddr::V6(address))
    })
}

fn parse_ipv6_hex(value: &str) -> Option<[u8; 16]> {
    if value.len() != 32 {
        return None;
    }
    let mut bytes = [0_u8; 16];
    for (digits, byte) in value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .zip(bytes.iter_mut())
    {
        let digits = std::str::from_utf8(digits).ok()?;
        *byte = u8::from_str_radix(digits, 16).ok()?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::{
        IpAddr, Ipv4Addr, Ipv6Addr, gateways_from_tables, parse_ipv4_route_table, parse_ipv6_hex,
        parse_ipv6_route_table,
    };

    #[test]
    fn collects_gateways_from_available_route_tables() {
        let ipv4 = "\
Iface Destination Gateway Flags RefCnt Use Metric Mask
eth0 00000000 0101A8C0 0003 0 0 0 00000000
";
        let ipv6 = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000000 00000000 00000000 eth0
";
        let gateway4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let gateway6 = IpAddr::V6("fe80::1".parse().expect("IPv6 address"));

        assert!(gateways_from_tables(None, None).is_empty());
        assert_eq!(gateways_from_tables(Some(ipv4), None), vec![gateway4]);
        assert_eq!(gateways_from_tables(None, Some(ipv6)), vec![gateway6]);
        assert_eq!(
            gateways_from_tables(Some(ipv4), Some(ipv6)),
            vec![gateway4, gateway6]
        );
    }

    #[test]
    fn parses_ipv4_default_gateway() {
        let table = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
";
        assert_eq!(
            parse_ipv4_route_table(table),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );
    }

    #[test]
    fn parses_ipv6_gateway_hex() {
        let bytes = parse_ipv6_hex("fe800000000000000000000000000001").expect("gateway bytes");
        assert_eq!(IpAddr::V6(Ipv6Addr::from(bytes)).to_string(), "fe80::1");
        assert!(parse_ipv6_hex("fe80::1").is_none());
    }

    #[test]
    fn rejects_invalid_ipv6_gateway_hex() {
        assert!(parse_ipv6_hex("zz000000000000000000000000000001").is_none());
        assert!(parse_ipv6_hex("").is_none());
    }

    #[test]
    fn default_gateways_are_local_or_empty() {
        for gateway in super::default_gateways() {
            match gateway {
                IpAddr::V4(address) => assert_ne!(address, Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(address) => assert_ne!(address, Ipv6Addr::UNSPECIFIED),
            }
        }
    }

    #[test]
    fn ipv4_route_table_ignores_non_default_and_malformed_rows() {
        let table = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask
eth0\t000011AC\t0101A8C0\t0003\t0\t0\t0\t00000000
eth1\t00000000\t0101A8C0\t0003\t0\t0\t0\t0000FFFF
eth2\t00000000\tnothex\t0003\t0\t0\t0\t00000000
eth3
";
        assert_eq!(parse_ipv4_route_table(table), None);
    }

    #[test]
    fn ipv4_route_table_skips_unspecified_gateway() {
        let table = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask
eth0\t00000000\t00000000\t0003\t0\t0\t0\t00000000
eth1\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000
";
        assert_eq!(
            parse_ipv4_route_table(table),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );
    }

    #[test]
    fn parses_ipv6_default_gateway_table() {
        let table = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000000 00000000 00000000 eth0
00000000000000000000000000000000 40 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000000 00000000 00000000 eth0
";
        assert_eq!(
            parse_ipv6_route_table(table),
            Some(IpAddr::V6("fe80::1".parse().expect("IPv6 address")))
        );
    }

    #[test]
    fn ipv6_route_table_ignores_non_default_and_malformed_rows() {
        let table = "\
00000000000000000000000000000001 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000000 00000000 00000000 eth0
00000000000000000000000000000000 40 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000000 00000000 00000000 eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 zz000000000000000000000000000001 00000000 00000000 00000000 eth0
00000000000000000000000000000000
";
        assert_eq!(parse_ipv6_route_table(table), None);
    }

    #[test]
    fn ipv6_route_table_skips_unspecified_gateway() {
        let table = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000000 00000000 eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000001 00000000 00000000 00000000 eth0
";
        assert_eq!(
            parse_ipv6_route_table(table),
            Some(IpAddr::V6("2001:db8::1".parse().expect("IPv6 address")))
        );
    }
}
