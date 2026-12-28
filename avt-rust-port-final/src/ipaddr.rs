//! The parts of Python's ipaddress module AVT uses, with the same rules for "private" and the same error texts.
use crate::py::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// ipaddress.ip_address(s)
pub fn ip(s: &str) -> R<IpAddr> {
    let bare = s.split('%').next().unwrap_or(s); // IPv6 scope ids are accepted
    let p = if bare.contains(':') { bare.parse::<Ipv6Addr>().map(IpAddr::V6).ok() } else { s.parse::<Ipv4Addr>().map(IpAddr::V4).ok() };
    p.ok_or_else(|| Ex::value(format!("{} does not appear to be an IPv4 or IPv6 address", repr_str(s))))
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Net {
    pub addr: IpAddr,
    pub len: u8,
}
fn bits(a: IpAddr) -> (u128, u8) {
    match a {
        IpAddr::V4(a) => (u32::from(a) as u128, 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    }
}
impl Net {
    pub fn contains(&self, a: IpAddr) -> bool {
        let ((n, w), (b, v)) = (bits(self.addr), bits(a));
        w == v && (self.len == 0 || (n ^ b) >> (w - self.len) == 0)
    }
    pub fn count(&self) -> u128 {
        let w = bits(self.addr).1;
        if w - self.len >= 128 { u128::MAX } else { 1 << (w - self.len) }
    }
    /// Usable addresses of an IPv4 network
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let IpAddr::V4(a) = self.addr else { return vec![] };
        let (first, last) = (u32::from(a), u32::from(a) + (self.count() - 1) as u32);
        if self.len >= 31 { (first..=last).map(Ipv4Addr::from).collect() } else { (first + 1..last).map(Ipv4Addr::from).collect() }
    }
}
impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}
/// ipaddress.ip_network(s, strict=strict)
pub fn network(s: &str, strict: bool) -> R<Net> {
    let bad = || Ex::value(format!("{} does not appear to be an IPv4 or IPv6 network", repr_str(s)));
    let (a, l) = s.split_once('/').map_or((s, None), |(a, l)| (a, Some(l)));
    let a = ip(a).map_err(|_| bad())?;
    let (n, w) = bits(a);
    let len = match l {
        None => w,
        Some(l) if is_digits(l) => l.parse().ok().filter(|l| *l <= w).ok_or_else(bad)?,
        Some(l) if w == 32 => {
            let m = u32::from(l.parse::<Ipv4Addr>().map_err(|_| bad())?);
            let ones = m.leading_ones();
            if ones + m.trailing_zeros() < 32 && m != 0 {
                return Err(bad());
            }
            ones as u8
        }
        Some(_) => return Err(bad()),
    };
    let mask = if len == 0 { 0 } else { u128::MAX << (w - len) };
    let base = n & mask & if w == 32 { u32::MAX as u128 } else { u128::MAX };
    if strict && base != n {
        return Err(Ex::value(format!("{s} has host bits set")));
    }
    let addr = if w == 32 { IpAddr::V4(Ipv4Addr::from(base as u32)) } else { IpAddr::V6(Ipv6Addr::from(base)) };
    Ok(Net { addr, len })
}
fn within(a: IpAddr, nets: &[&str]) -> bool {
    nets.iter().any(|n| network(n, true).is_ok_and(|n| n.contains(a)))
}
/// ip_address(a).is_private
pub fn is_private(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(_) => {
            within(a, &["0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.0.170/31", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32"])
                && !within(a, &["192.0.0.9/32", "192.0.0.10/32"])
        }
        IpAddr::V6(v) => {
            if let Some(m) = v.to_ipv4_mapped() {
                return is_private(IpAddr::V4(m));
            }
            within(a, &["::1/128", "::/128", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "fc00::/7", "fe80::/10"])
                && !within(a, &["2001:1::1/128", "2001:1::2/128", "2001:3::/32", "2001:4:112::/48", "2001:20::/28", "2001:30::/28"])
        }
    }
}
pub fn is_link_local(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(_) => within(a, &["fe80::/10"]),
    }
}
pub fn is_reserved(a: IpAddr) -> bool {
    within(a, &["240.0.0.0/4", "::/8", "100::/8", "200::/7", "400::/6", "800::/5", "1000::/4", "4000::/3", "6000::/3", "8000::/3", "a000::/3", "c000::/3", "e000::/4", "f000::/5", "f800::/6", "fe00::/9"])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn like_python() {
        assert_eq!(ip("10.0.0.300").unwrap_err().msg, "'10.0.0.300' does not appear to be an IPv4 or IPv6 address");
        for (a, p) in [("10.1.2.3", true), ("8.8.8.8", false), ("172.32.0.1", false), ("203.0.113.9", true), ("100.64.0.1", false), ("::1", true), ("2606:4700::1", false), ("fd00::1", true)] {
            assert_eq!(is_private(ip(a).unwrap()), p, "{a}");
        }
        assert_eq!(network("10.1.2.3/24", false).unwrap().to_string(), "10.1.2.0/24");
        assert!(network("10.1.2.3/24", true).is_err() && network("10.0.0.0/255.255.0.0", true).unwrap().len == 16);
        assert_eq!(network("10.1.2.0/29", true).unwrap().hosts().len(), 6);

    }
}
