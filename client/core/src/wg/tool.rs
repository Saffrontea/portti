//! Kernel WireGuard through wg(8): FreeBSD wg(4) and Linux both. `set` is
//! `wg setconf` (exact replacement, like UAPI's replace_peers), fed through
//! stdin so the private key never touches a file; `get` parses
//! `wg show <if> dump`. Only creating/destroying the interface differs per OS.

use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};

use super::{Backend, Cidr, Config, Key, PeerStatus, Status};
use crate::{Error, Kind, Result};

#[derive(Clone, Copy, Debug)]
pub enum Os {
    FreeBsd,
    Linux,
}

pub struct WgTool {
    pub os: Os,
}

fn run(cmd: &str, args: &[&str], stdin: Option<&str>) -> Result<String> {
    let mut c = Command::new(cmd);
    c.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = c
        .spawn()
        .map_err(|e| Error::new(Kind::Io, format!("{cmd}: {e}")))?;
    if let Some(s) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(s.as_bytes())
            .map_err(|e| Error::new(Kind::Io, e.to_string()))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| Error::new(Kind::Io, e.to_string()))?;
    if !out.status.success() {
        return Err(Error::new(
            Kind::Io,
            format!(
                "{cmd} {}: {}",
                args.first().unwrap_or(&""),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `cfg` in wg(8) configuration format (for `wg setconf`).
pub fn encode_conf(cfg: &Config) -> String {
    let mut s = format!(
        "[Interface]\nPrivateKey = {}\n",
        cfg.private_key.to_base64()
    );
    if let Some(p) = cfg.listen_port {
        s += &format!("ListenPort = {p}\n");
    }
    for p in &cfg.peers {
        s += &format!("\n[Peer]\nPublicKey = {}\n", p.public_key.to_base64());
        if let Some(e) = p.endpoint {
            s += &format!("Endpoint = {e}\n");
        }
        if !p.allowed_ips.is_empty() {
            s += &format!(
                "AllowedIPs = {}\n",
                p.allowed_ips
                    .iter()
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if let Some(k) = p.persistent_keepalive {
            s += &format!("PersistentKeepalive = {k}\n");
        }
    }
    s
}

/// Parse `wg show <if> dump` (tab-separated; first line is the interface).
pub fn decode_dump(text: &str) -> Result<Status> {
    let bad = || Error::new(Kind::Io, "wg dump: malformed");
    let mut lines = text.lines().filter(|l| !l.is_empty());
    let first: Vec<&str> = lines.next().ok_or_else(bad)?.split('\t').collect();
    if first.len() < 4 {
        return Err(bad());
    }
    let public_key = if first[1] == "(none)" {
        None
    } else {
        Some(Key::from_base64(first[1])?)
    };
    let listen_port = first[2].parse::<u16>().map_err(|_| bad())?;
    let mut st = Status {
        public_key,
        listen_port: (listen_port != 0).then_some(listen_port),
        peers: vec![],
    };
    for l in lines {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() < 8 {
            return Err(bad());
        }
        st.peers.push(PeerStatus {
            public_key: Some(Key::from_base64(f[0])?),
            endpoint: if f[2] == "(none)" {
                None
            } else {
                Some(f[2].parse::<SocketAddr>().map_err(|_| bad())?)
            },
            allowed_ips: if f[3] == "(none)" {
                vec![]
            } else {
                f[3].split(',')
                    .map(|c| c.parse::<Cidr>())
                    .collect::<Result<_>>()?
            },
            last_handshake: Some(f[4].parse::<u64>().map_err(|_| bad())?).filter(|t| *t != 0),
            rx_bytes: f[5].parse().map_err(|_| bad())?,
            tx_bytes: f[6].parse().map_err(|_| bad())?,
            persistent_keepalive: if f[7] == "off" {
                None
            } else {
                Some(f[7].parse().map_err(|_| bad())?)
            },
        });
    }
    Ok(st)
}

impl WgTool {
    fn exists(&self, ifname: &str) -> bool {
        match self.os {
            Os::FreeBsd => run("ifconfig", &[ifname], None).is_ok(),
            Os::Linux => run("ip", &["link", "show", ifname], None).is_ok(),
        }
    }
}

impl Backend for WgTool {
    fn kind(&self) -> &'static str {
        match self.os {
            Os::FreeBsd => "kernel-freebsd",
            Os::Linux => "kernel-linux",
        }
    }

    fn ensure(&self, ifname: &str) -> Result<()> {
        if !super::valid_ifname(ifname) {
            return Err(Error::new(Kind::Invalid, "bad interface name"));
        }
        if self.exists(ifname) {
            return Ok(());
        }
        match self.os {
            Os::FreeBsd => run("ifconfig", &["wg", "create", "name", ifname], None),
            Os::Linux => run("ip", &["link", "add", ifname, "type", "wireguard"], None),
        }
        .map(|_| ())
    }

    fn set(&self, ifname: &str, cfg: &Config) -> Result<()> {
        run(
            "wg",
            &["setconf", ifname, "/dev/stdin"],
            Some(&encode_conf(cfg)),
        )
        .map(|_| ())
    }

    fn get(&self, ifname: &str) -> Result<Option<Status>> {
        if !self.exists(ifname) {
            return Ok(None);
        }
        decode_dump(&run("wg", &["show", ifname, "dump"], None)?).map(Some)
    }

    fn destroy(&self, ifname: &str) -> Result<()> {
        if !self.exists(ifname) {
            return Ok(());
        }
        match self.os {
            Os::FreeBsd => run("ifconfig", &[ifname, "destroy"], None),
            Os::Linux => run("ip", &["link", "del", ifname], None),
        }
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::super::Peer;
    use super::*;

    #[test]
    fn malformed_dump_values_are_not_silently_defaulted() {
        let key = Key([2; 32]).to_base64();
        let header = ["(none)", key.as_str(), "51820", "off"];
        let peer = [
            key.as_str(),
            "(none)",
            "192.0.2.1:51820",
            "0.0.0.0/0",
            "0",
            "123",
            "456",
            "25",
        ];
        for field in [1, 2] {
            let mut broken = header;
            broken[field] = "invalid";
            assert!(
                decode_dump(&broken.join("\t")).is_err(),
                "invalid interface field {field}"
            );
        }
        for field in [2, 4, 5, 6, 7] {
            let mut broken = peer;
            broken[field] = "invalid";
            let dump = format!("{}\n{}\n", header.join("\t"), broken.join("\t"));
            assert!(decode_dump(&dump).is_err(), "invalid peer field {field}");
        }
        let no_key = "(none)\t(none)\t0\toff\n";
        assert_eq!(decode_dump(no_key).unwrap().public_key, None);
        let mut inactive = peer;
        inactive[2] = "(none)";
        inactive[7] = "off";
        let status =
            decode_dump(&format!("{}\n{}", header.join("\t"), inactive.join("\t"))).unwrap();
        assert!(status.peers[0].endpoint.is_none());
    }

    #[test]
    fn conf_and_dump() {
        let cfg = Config {
            private_key: Key([1; 32]),
            listen_port: Some(51820),
            peers: vec![Peer {
                public_key: Key([2; 32]),
                endpoint: Some("10.1.0.1:51820".parse().unwrap()),
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
                persistent_keepalive: Some(25),
            }],
        };
        let c = encode_conf(&cfg);
        assert!(c.starts_with(&format!(
            "[Interface]\nPrivateKey = {}\nListenPort = 51820\n",
            Key([1; 32]).to_base64()
        )));
        assert!(
            c.contains("AllowedIPs = 0.0.0.0/0, ::/0\n")
                && c.contains("PersistentKeepalive = 25\n")
        );

        // verbatim shape of `wg show wg0 dump` on FreeBSD 15.1 (keys replaced)
        let k1 = Key([1; 32]);
        let k2 = Key([2; 32]);
        let dump = format!(
            "{}\t{}\t0\toff\n{}\t(none)\t10.1.0.1:51820\t0.0.0.0/0\t1797181089\t1316\t1532\t25\n",
            k1.to_base64(),
            k1.public().to_base64(),
            k2.to_base64()
        );
        let st = decode_dump(&dump).unwrap();
        assert_eq!(st.public_key, Some(k1.public()));
        assert_eq!(st.listen_port, None, "0 = random port");
        assert_eq!(st.peers[0].public_key, Some(k2));
        assert_eq!(st.peers[0].last_handshake, Some(1797181089));
        assert_eq!(
            (
                st.peers[0].rx_bytes,
                st.peers[0].tx_bytes,
                st.peers[0].persistent_keepalive
            ),
            (1316, 1532, Some(25))
        );
        assert!(decode_dump("garbage").is_err());
    }
}
