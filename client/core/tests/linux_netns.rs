//! Linux NetConfig against the real iproute2 / nftables, inside a throwaway
//! network namespace (no root needed):
//!     cargo test --test linux_netns --no-run   # then, with the printed binary:
//!     unshare -rn <binary> --ignored --nocapture
#![cfg(target_os = "linux")]

use std::process::Command;

use portti_client_core::device::DirectRule;
use portti_client_core::net::{Linux, NetConfig};

fn sh(c: &str) -> String {
    let o = Command::new("sh").args(["-c", c]).output().unwrap();
    assert!(
        o.status.success(),
        "{c}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
#[ignore = "needs its own network namespace (unshare -rn)"]
fn linux_netconfig_in_a_namespace() {
    // the underlay: a LAN with a default gateway
    sh("ip link set lo up; ip link add u0 type dummy; ip address add 192.0.2.10/24 dev u0; ip link set u0 up; ip route add default via 192.0.2.1");
    // stand-in for the tunnel interface (a kernel wg needs the module)
    sh("ip link add wg0 type dummy; ip -6 address add 2001:db8:2::3/64 dev wg0 nodad");
    let n = Linux;
    assert_eq!(n.default_gateway().unwrap().as_deref(), Some("192.0.2.1"));
    n.configure(
        "wg0",
        "10.2.0.3/24".parse().unwrap(),
        Some("10.2.0.1".parse().unwrap()),
    )
    .unwrap();
    n.configure(
        "wg0",
        "10.2.0.3/24".parse().unwrap(),
        Some("10.2.0.1".parse().unwrap()),
    )
    .unwrap(); // re-apply: same result
    let a = sh("ip -4 -o address show dev wg0");
    assert!(
        a.contains("inet 10.2.0.3/24") && a.matches("inet ").count() == 1,
        "{a}"
    );
    assert!(sh("ip -o link show dev wg0").contains("mtu 1420"));
    assert!(
        sh("ip -6 -o address show dev wg0").contains("2001:db8:2::3/64"),
        "updating IPv4 must preserve the interface IPv6 address"
    );
    n.configure("wg0", "2001:db8:2::4/64".parse().unwrap(), None)
        .unwrap();
    assert!(sh("ip -4 -o address show dev wg0").contains("10.2.0.3/24"));
    let v6 = sh("ip -6 -o address show dev wg0");
    assert!(
        v6.contains("2001:db8:2::4/64") && !v6.contains("2001:db8:2::3/64"),
        "{v6}"
    );
    // Reject mismatched point-to-point addresses before flushing the old one.
    sh("ip link add tun0 type dummy; ip address add 10.9.0.3/24 dev tun0");
    assert!(n
        .configure(
            "tun0",
            "10.9.0.4/24".parse().unwrap(),
            Some("2001:db8::1".parse().unwrap())
        )
        .is_err());
    assert!(
        sh("ip -4 -o address show dev tun0").contains("10.9.0.3/24"),
        "invalid peer must not erase the working address"
    );
    // the direct peer's endpoint via the underlay, then the default into the tunnel
    n.host_route("10.0.0.4", Some("192.0.2.1")).unwrap();
    n.set_default("10.2.0.1").unwrap();
    let r = sh("ip -4 route show");
    assert!(r.contains("default via 10.2.0.1 dev wg0"), "{r}");
    assert!(r.contains("10.0.0.4 via 192.0.2.1 dev u0"), "{r}");
    assert_eq!(
        sh("ip -4 route get 10.0.0.4").split_whitespace().nth(2),
        Some("192.0.2.1")
    );
    assert!(sh("ip -4 route get 1.1.1.1").contains("dev wg0"));
    // down: the previous default comes back, host route gone
    n.host_route("10.0.0.4", None).unwrap();
    n.set_default("192.0.2.1").unwrap();
    let r = sh("ip -4 route show");
    assert!(
        r.contains("default via 192.0.2.1 dev u0") && !r.contains("10.0.0.4"),
        "{r}"
    );

    // IPv6 endpoints need a single-host /128 route, not an IPv4 /32.
    sh("ip -6 address add 2001:db8::10/64 dev u0 nodad");
    n.host_route("2001:db8:1::5", Some("2001:db8::1")).unwrap();
    let r = sh("ip -6 route show");
    assert!(r.contains("2001:db8:1::5 via 2001:db8::1 dev u0"), "{r}");
    n.host_route("2001:db8:1::5", None).unwrap();
    assert!(!sh("ip -6 route show").contains("2001:db8:1::5"));

    // a connector's filter (nftables), applied twice (replace, not append)
    let rules = vec![DirectRule {
        src: "10.2.0.3".into(),
        dst: vec!["10.4.0.20/32".into()],
        proto: "tcp".into(),
        ports: vec![5432, 80],
        app: "files".into(),
    }];
    if Command::new("nft")
        .arg("list")
        .arg("tables")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        n.set_peer_filter("wg0", "10.2.0.1", &rules).unwrap();
        n.set_peer_filter("wg0", "10.2.0.1", &rules).unwrap();
        let t = sh("nft list table inet portti_peers");
        assert_eq!(t.matches("ptpeer:files").count(), 1, "{t}");
        assert!(
            t.contains(
                "iifname \"wg0\" ip saddr 10.2.0.3 ip daddr 10.4.0.20 tcp dport { 80, 5432 }"
            ) || t.contains("tcp dport { 5432, 80 }"),
            "{t}"
        );
        n.set_peer_filter("wg0", "10.2.0.1", &[]).unwrap();
        assert!(!sh("nft list table inet portti_peers").contains("ptpeer:files"));
        println!("nft: ok");
    } else {
        println!("nft: not usable here (skipped)");
    }
}

#[test]
#[ignore = "needs unshare and setpriv to exercise a route deletion permission failure"]
fn linux_route_delete_permission_failure() {
    if std::env::var_os("PORTTI_ROUTE_DELETE_CHILD").is_some() {
        let n = Linux;
        assert!(
            n.host_route("203.0.113.7", None).is_err(),
            "deleting an existing route without permission must report failure"
        );
        assert!(sh("ip -4 route show exact 203.0.113.7/32").contains("203.0.113.7"));
        n.host_route("203.0.113.8", None).unwrap(); // already absent
        return;
    }
    let output = Command::new("unshare").args(["-rn", "sh", "-c",
        "ip route add blackhole 203.0.113.7/32 && exec setpriv --bounding-set=-net_admin \"$1\" --ignored --exact linux_route_delete_permission_failure", "sh"])
        .arg(std::env::current_exe().unwrap()).env("PORTTI_ROUTE_DELETE_CHILD", "1").output().unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
