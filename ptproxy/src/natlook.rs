//! Original destination of a pf-`rdr`ed connection via DIOCNATLOOK on /dev/pf.
//!
//! Layout checked against <net/pfvar.h> on FreeBSD 15.1/arm64:
//! sizeof(struct pfioc_natlook) == 76, DIOCNATLOOK == 0xc04c4417, PF_OUT == 2.

use std::fs::File;
use std::io;
use std::net::SocketAddrV4;

#[repr(C)]
#[derive(Default)]
struct PfiocNatlook {
    saddr: [u8; 16],
    daddr: [u8; 16],
    rsaddr: [u8; 16],
    rdaddr: [u8; 16],
    sport: u16, // network byte order
    dport: u16,
    rsport: u16,
    rdport: u16,
    af: u8, // sa_family_t is 8 bits on FreeBSD
    proto: u8,
    direction: u8,
    _pad: u8,
}

const _: () = assert!(std::mem::size_of::<PfiocNatlook>() == 76);

#[cfg(target_os = "freebsd")]
pub const DIOCNATLOOK: libc::c_ulong = 0xc04c_4417;
const PF_OUT: u8 = 2;
const AF_INET: u8 = 2;

/// Transport of the pf state to look up.
#[derive(Clone, Copy)]
pub enum Proto {
    Tcp = 6,
    Udp = 17,
}

pub fn open(path: &str) -> io::Result<File> {
    // DIOCNATLOOK is allowed on a read-only descriptor.
    File::open(path)
}

/// `client` is the peer of the accepted socket (or the datagram's source),
/// `local` its local address (the rdr target). Returns the address the
/// client originally sent to.
pub fn lookup(
    pf: &File,
    proto: Proto,
    client: SocketAddrV4,
    local: SocketAddrV4,
) -> io::Result<SocketAddrV4> {
    let mut nl = PfiocNatlook::default();
    nl.saddr[..4].copy_from_slice(&client.ip().octets());
    nl.sport = client.port().to_be();
    nl.daddr[..4].copy_from_slice(&local.ip().octets());
    nl.dport = local.port().to_be();
    nl.af = AF_INET;
    nl.proto = proto as u8;
    nl.direction = PF_OUT;
    ioctl_natlook(pf, &mut nl)?;
    let ip = [nl.rdaddr[0], nl.rdaddr[1], nl.rdaddr[2], nl.rdaddr[3]];
    Ok(SocketAddrV4::new(ip.into(), u16::from_be(nl.rdport)))
}

#[cfg(target_os = "freebsd")]
fn ioctl_natlook(pf: &File, nl: &mut PfiocNatlook) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: nl is a properly sized, initialized repr(C) struct matching the kernel ABI.
    let r = unsafe { libc::ioctl(pf.as_raw_fd(), DIOCNATLOOK, nl as *mut PfiocNatlook) };
    if r == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(target_os = "freebsd"))]
fn ioctl_natlook(_: &File, _: &mut PfiocNatlook) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "DIOCNATLOOK needs FreeBSD pf",
    ))
}
