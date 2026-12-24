//! Privilege drop + Capsicum (worker and signer).
//!
//! The worker enters capability mode: no new files, no connect(2)/bind(2),
//! no global namespaces. Descriptors it keeps are narrowed further with
//! cap_rights_limit(2) / cap_ioctls_limit(2).

use std::ffi::CString;
use std::io;
use std::os::fd::RawFd;

fn check(r: libc::c_int, what: &str) -> io::Result<()> {
    if r == -1 {
        let e = io::Error::last_os_error();
        Err(io::Error::new(e.kind(), format!("{what}: {e}")))
    } else {
        Ok(())
    }
}

pub struct Account {
    pub uid: libc::uid_t,
    pub gid: libc::gid_t,
}

/// Look up a user while we can still read the password database.
pub fn lookup_user(name: &str) -> io::Result<Account> {
    let c = CString::new(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: getpwnam returns a pointer into static storage or NULL; we copy out immediately.
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    if pw.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no such user: {name}"),
        ));
    }
    // SAFETY: pw is non-null and points to a valid passwd struct.
    let (uid, gid) = unsafe { ((*pw).pw_uid, (*pw).pw_gid) };
    if uid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to run as uid 0",
        ));
    }
    Ok(Account { uid, gid })
}

pub fn drop_privileges(a: &Account) -> io::Result<()> {
    // SAFETY: plain syscalls with valid arguments.
    unsafe {
        check(libc::setgroups(1, &a.gid), "setgroups")?;
        check(libc::setgid(a.gid), "setgid")?;
        check(libc::setuid(a.uid), "setuid")?;
        if libc::setuid(0) == 0 {
            return Err(io::Error::other("privilege drop failed: could regain root"));
        }
    }
    Ok(())
}

fn rights(list: &[u64]) -> libc::cap_rights_t {
    // cap_rights_init(3) takes a 0-terminated variadic list; pad a fixed
    // number of slots with 0 (the first 0 ends the list).
    assert!(list.len() <= 6 && list.iter().all(|&r| r != 0));
    let mut a = [0u64; 6];
    a[..list.len()].copy_from_slice(list);
    // SAFETY: cap_rights_t is plain data that __cap_rights_init fully initializes.
    unsafe {
        let mut r: libc::cap_rights_t = std::mem::zeroed();
        libc::__cap_rights_init(
            libc::CAP_RIGHTS_VERSION,
            &mut r,
            a[0],
            a[1],
            a[2],
            a[3],
            a[4],
            a[5],
            0u64,
        );
        r
    }
}

pub fn limit(fd: RawFd, list: &[u64], what: &str) -> io::Result<()> {
    let r = rights(list);
    // SAFETY: fd is owned by us; r is initialized.
    check(
        unsafe { libc::cap_rights_limit(fd, &r) },
        &format!("cap_rights_limit({what})"),
    )
}

pub fn limit_ioctls(fd: RawFd, cmds: &[libc::c_ulong], what: &str) -> io::Result<()> {
    // SAFETY: cmds points to cmds.len() valid ioctl numbers.
    check(
        unsafe { libc::cap_ioctls_limit(fd, cmds.as_ptr(), cmds.len()) },
        &format!("cap_ioctls_limit({what})"),
    )
}

/// For the process that holds a key: nobody may trace it (not even its own
/// uid: ptrace, procfs, ktrace) and it never dumps core.
pub fn no_trace() -> io::Result<()> {
    let mut v: libc::c_int = libc::PROC_TRACE_CTL_DISABLE;
    // SAFETY: procctl on our own pid with a valid int argument; setrlimit
    // with a valid struct.
    unsafe {
        check(
            libc::procctl(
                libc::P_PID,
                libc::getpid() as libc::id_t,
                libc::PROC_TRACE_CTL,
                &mut v as *mut _ as *mut libc::c_void,
            ),
            "procctl(PROC_TRACE_CTL)",
        )?;
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        check(
            libc::setrlimit(libc::RLIMIT_CORE, &zero),
            "setrlimit(RLIMIT_CORE)",
        )?;
    }
    Ok(())
}

pub fn enter() -> io::Result<()> {
    // SAFETY: no arguments; affects the whole process (all threads).
    check(unsafe { libc::cap_enter() }, "cap_enter")
}

pub fn in_capability_mode() -> bool {
    let mut mode: libc::c_uint = 0;
    // SAFETY: mode is a valid out pointer.
    unsafe { libc::cap_getmode(&mut mode) == 0 && mode == 1 }
}

/// Self-test after cap_enter: opening a path must fail with ECAPMODE.
pub fn probe_open(path: &str) -> String {
    match std::fs::File::open(path) {
        Ok(_) => "open succeeded (NOT sandboxed!)".into(),
        Err(e) if e.raw_os_error() == Some(libc::ECAPMODE) => "ECAPMODE".into(),
        Err(e) => format!("{e}"),
    }
}
