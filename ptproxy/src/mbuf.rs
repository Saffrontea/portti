//! Receive-buffer sizing from the host's mbuf pools, computed at startup.
//!
//! The kernel bounds a socket's receive buffer twice: queued data (sb_ccc)
//! against SO_RCVBUF (hiwat), and mbuf storage (sb_mbcnt: MSIZE per mbuf
//! plus its cluster) against sb_mbmax = waste_factor × hiwat. A queued
//! datagram is one mbuf for the sender's address plus its data: inside the
//! mbuf when small, else in a 2 KiB cluster. So one socket pins at most
//! waste × hiwat bytes, and per zone at worst:
//!   mbufs:    waste × hiwat / MSIZE                  (tiny datagrams)
//!   clusters: waste × hiwat / (2 × MSIZE + MCLBYTES) (datagrams just past an mbuf)
//! Measured on FreeBSD 15 loopback: 40 B datagrams into 256 KiB stop at 4096
//! (the mbmax bound), 2 mbufs each; 1252 B datagrams into 1 MiB stop at 826
//! (the hiwat bound), one mbuf and one cluster each.
//!
//! Exhausting either zone stalls the whole host's network, so a buffer is
//! sized for its worst case, not for well-formed QUIC.
//!
//! Arithmetic: every step is checked (`checked_mul`, `checked_div`, ...).
//! The inputs come from sysctl, so no bound on them is assumed: an overflow,
//! a zero divisor or a value that does not fit the C type is `None` or an
//! error, never a wrapped or saturated number. A caller that gets one keeps
//! the kernel's default buffer: without a budget nothing is raised. With
//! today's sysctls (32-bit counts widened to u64, times at most 2560) no
//! step comes near overflowing; the checks are what make that a guarantee.

use std::io;
use std::os::fd::AsRawFd;

const MSIZE: u64 = 256;
const MCLBYTES: u64 = 2048;

#[derive(Clone, Copy, Debug)]
pub struct Pools {
    pub mbufs: u64,
    pub clusters: u64,
    pub waste: u64,
    pub sb_max: u64,
    /// The default SO_RCVBUF of a new UDP socket.
    pub udp_recvspace: u64,
}

impl Pools {
    pub fn read() -> io::Result<Pools> {
        Ok(Pools {
            mbufs: sysctl("kern.ipc.nmbufs")?,
            clusters: sysctl("kern.ipc.nmbclusters")?,
            waste: sysctl("kern.ipc.sockbuf_waste_factor")?,
            sb_max: sysctl("kern.ipc.maxsockbuf")?,
            udp_recvspace: sysctl("net.inet.udp.recvspace")?,
        })
    }

    /// The largest SO_RCVBUF whose worst case stays within 1/`div` of each zone,
    /// and that setsockopt accepts (hiwat ≤ sb_max × MCLBYTES / (MSIZE + MCLBYTES)).
    /// Divisions round down, so the result never exceeds the share.
    /// `None`: `div` or the waste factor is 0, or a product overflows u64.
    pub fn rcvbuf(&self, div: u64) -> Option<u64> {
        let per_datagram_cluster = MSIZE.checked_mul(2)?.checked_add(MCLBYTES)?;
        let by_mbufs = self
            .mbufs
            .checked_div(div)?
            .checked_mul(MSIZE)?
            .checked_div(self.waste)?;
        let by_clusters = self
            .clusters
            .checked_div(div)?
            .checked_mul(per_datagram_cluster)?
            .checked_div(self.waste)?;
        let accepted = self
            .sb_max
            .checked_mul(MCLBYTES)?
            .checked_div(MSIZE.checked_add(MCLBYTES)?)?;
        Some(by_mbufs.min(by_clusters).min(accepted))
    }

    /// Worst-case (mbufs, clusters) pinned by one socket with this hiwat,
    /// rounded up as `sockets` counts them (a partial mbuf takes a whole one).
    /// `None`: waste × hiwat overflows u64.
    pub fn worst(&self, hiwat: u64) -> Option<(u64, u64)> {
        let pinned = self.waste.checked_mul(hiwat)?;
        let per_datagram_cluster = MSIZE.checked_mul(2)?.checked_add(MCLBYTES)?;
        // div_ceil cannot overflow; its divisors are nonzero constants
        Some((
            pinned.div_ceil(MSIZE),
            pinned.div_ceil(per_datagram_cluster),
        ))
    }

    /// How many sockets with this hiwat fit, all at their worst, in 1/`div`
    /// of each zone. One socket's worst case is rounded up (a partial mbuf
    /// still takes a whole one), the count down: never more than the share.
    /// `None`: `div`, `hiwat` or the waste factor is 0, or a product overflows.
    pub fn sockets(&self, div: u64, hiwat: u64) -> Option<u64> {
        let (m, c) = self.worst(hiwat)?;
        let by_mbufs = self.mbufs.checked_div(div)?.checked_div(m)?;
        let by_clusters = self.clusters.checked_div(div)?.checked_div(c)?;
        Some(by_mbufs.min(by_clusters))
    }
}

fn sysctl(name: &str) -> io::Result<u64> {
    let c = std::ffi::CString::new(name).unwrap();
    let mut v = [0u8; 8];
    let mut len = v.len();
    // SAFETY: v is a writable buffer of len bytes; no new value is set.
    if unsafe {
        libc::sysctlbyname(
            c.as_ptr(),
            v.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null(),
            0,
        )
    } == -1
    {
        return Err(io::Error::other(format!(
            "{name}: {}",
            io::Error::last_os_error()
        )));
    }
    match len {
        4 => Ok(u64::from(u32::from_ne_bytes(v[..4].try_into().unwrap()))),
        8 => Ok(u64::from_ne_bytes(v)),
        n => Err(io::Error::other(format!("{name}: unexpected size {n}"))),
    }
}

pub fn get_rcvbuf(s: &impl AsRawFd) -> io::Result<u64> {
    let mut v: libc::c_int = 0;
    let mut l = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: v and l describe a valid c_int out-parameter.
    if unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&mut v as *mut libc::c_int).cast(),
            &mut l,
        )
    } == -1
    {
        return Err(io::Error::last_os_error());
    }
    // hiwat is never negative; a negative value would be a kernel bug, reported as such
    u64::try_from(v).map_err(|_| io::Error::other(format!("SO_RCVBUF reported {v}")))
}

pub fn set_rcvbuf(s: &impl AsRawFd, bytes: u64) -> io::Result<()> {
    // refused, not clamped: a smaller buffer than asked is the caller's decision
    let v = libc::c_int::try_from(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("SO_RCVBUF {bytes} does not fit a C int"),
        )
    })?;
    // SAFETY: v is a valid c_int option value.
    if unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&v as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as _,
        )
    } == -1
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The 1 GiB lab VM (FreeBSD 15 defaults for its memory).
    const LAB: Pools = Pools {
        mbufs: 399_412,
        clusters: 62_408,
        waste: 8,
        sb_max: 8 << 20,
        udp_recvspace: 42_080,
    };

    #[test]
    fn worst_case_within_share() {
        for div in [4, 16, 64] {
            let h = LAB.rcvbuf(div).unwrap();
            let (m, c) = LAB.worst(h).unwrap();
            assert!(
                m <= LAB.mbufs / div && c <= LAB.clusters / div,
                "div {div}: {h} pins {m} mbufs, {c} clusters"
            );
        }
        // on the lab VM the mbuf zone binds: 1/16 of 399412 mbufs
        assert_eq!(LAB.rcvbuf(16), Some(399_412 / 16 * 256 / 8));
    }

    #[test]
    fn sockets_all_at_worst_within_share() {
        let h = LAB.udp_recvspace;
        // one socket at worst: 336640 B = 1315 mbufs or 132 clusters (rounded up)
        let n = LAB.sockets(4, h).unwrap();
        assert_eq!(n, 75, "mbuf zone binds: 99853 / 1315");
        let (m, c) = LAB.worst(h).unwrap();
        assert_eq!(
            (m, c),
            (1315, 132),
            "what sockets() counts, and what the log shows"
        );
        assert!(n * m <= LAB.mbufs / 4 && n * c <= LAB.clusters / 4);
        assert!((n + 1) * m > LAB.mbufs / 4, "and one more would not fit");
    }

    #[test]
    fn capped_where_setsockopt_refuses() {
        let big = Pools {
            mbufs: u32::MAX as u64,
            clusters: u32::MAX as u64,
            ..LAB
        };
        assert_eq!(big.rcvbuf(16), Some((8u64 << 20) * 2048 / 2304));
    }

    #[test]
    fn overflow_and_zero_are_none() {
        assert_eq!(LAB.rcvbuf(0), None);
        assert_eq!(Pools { waste: 0, ..LAB }.rcvbuf(16), None);
        assert_eq!(
            Pools {
                mbufs: u64::MAX,
                ..LAB
            }
            .rcvbuf(1),
            None
        );
        assert_eq!(
            Pools {
                sb_max: u64::MAX,
                ..LAB
            }
            .rcvbuf(16),
            None
        );
        assert_eq!(LAB.worst(u64::MAX), None);
        assert_eq!(LAB.sockets(0, 42_080), None);
        assert_eq!(LAB.sockets(4, 0), None);
        assert_eq!(Pools { waste: 0, ..LAB }.sockets(4, 42_080), None);
        assert_eq!(LAB.sockets(4, u64::MAX), None);
    }

    #[test]
    fn oversized_rcvbuf_is_refused_not_clamped() {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let e = set_rcvbuf(&s, u64::from(u32::MAX)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn kernel_accepts_and_reports_the_size() {
        let p = Pools::read().unwrap();
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let h = p.rcvbuf(16).unwrap();
        set_rcvbuf(&s, h).unwrap();
        assert_eq!(get_rcvbuf(&s).unwrap(), h);
    }
}
