//! C ABI. See include/portti_client.h.
//!
//! Every call returns a JSON envelope string owned by the caller (free with
//! `portti_string_free`): `{"ok": <result>}` or
//! `{"error": {"kind": "...", "message": "..."}}`. Panics never cross the
//! boundary. A client handle may be used from several threads.
//!
//! Two modes, same calls: embedded (the core runs in this process) or remote
//! (config `{"agent_socket": "..."}`: every call goes to a running portti-agent
//! over IPC; `next_event {"timeout_ms": N}` reads its event stream).

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};

use serde_json::{json, Value};

use crate::ipc::{Events, IpcClient};
use crate::{Client, Config, Error, Kind};

enum Inner {
    Local(Client),
    Remote {
        ipc: IpcClient,
        events: std::sync::Mutex<Option<Events>>,
    },
}

pub struct PorttiClient {
    inner: Inner,
}

impl PorttiClient {
    fn call(&self, method: &str, args: &Value) -> Result<Value, Error> {
        match &self.inner {
            Inner::Local(c) => c.dispatch(method, args),
            Inner::Remote { ipc, events } if method == "next_event" => {
                let timeout = std::time::Duration::from_millis(
                    args.get("timeout_ms")
                        .and_then(|t| t.as_u64())
                        .unwrap_or(30_000),
                );
                let mut ev = events.lock().unwrap();
                if ev.is_none() {
                    *ev = Some(ipc.subscribe()?);
                }
                match ev.as_mut().unwrap().next(timeout) {
                    Ok(e) => Ok(json!({"event": e})),
                    Err(e) => {
                        *ev = None; // reconnect on the next call
                        Err(e)
                    }
                }
            }
            Inner::Remote { ipc, .. } => ipc.call(method, args),
        }
    }
}

fn envelope(r: Result<Value, Error>) -> *mut c_char {
    let v = match r {
        Ok(v) => json!({"ok": v}),
        Err(e) => json!({"error": {"kind": e.kind.as_str(), "message": e.message}}),
    };
    // serde_json never emits interior NULs
    CString::new(v.to_string())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

unsafe fn arg<'a>(p: *const c_char, what: &str) -> Result<&'a str, Error> {
    if p.is_null() {
        return Err(Error::new(Kind::Invalid, format!("{what} is NULL")));
    }
    // SAFETY: caller passes a NUL-terminated string valid for the call.
    unsafe { CStr::from_ptr(p) }
        .to_str()
        .map_err(|_| Error::new(Kind::Invalid, format!("{what} is not UTF-8")))
}

fn guard(f: impl FnOnce() -> Result<Value, Error>) -> *mut c_char {
    envelope(
        catch_unwind(AssertUnwindSafe(f))
            .unwrap_or_else(|_| Err(Error::new(Kind::Invalid, "internal panic"))),
    )
}

/// Library version, static string (do not free).
#[no_mangle]
pub extern "C" fn portti_core_version() -> *const c_char {
    static V: &CStr =
        match CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes()) {
            Ok(v) => v,
            Err(_) => c"?",
        };
    V.as_ptr()
}

/// Create a client from a JSON config. On failure returns NULL and, if
/// `err_out` is not NULL, stores an error envelope there (free it).
///
/// # Safety
/// `config_json` must be a NUL-terminated string; `err_out` NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn portti_client_new(
    config_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut PorttiClient {
    let r = catch_unwind(AssertUnwindSafe(|| -> Result<Inner, Error> {
        let s = unsafe { arg(config_json, "config") }?;
        let v: Value = serde_json::from_str(s)
            .map_err(|e| Error::new(Kind::Invalid, format!("config: {e}")))?;
        if let Some(sock) = v.get("agent_socket").and_then(|a| a.as_str()) {
            let ipc = IpcClient::new(sock);
            ipc.call("hello", &json!({}))?; // fail early if no agent (or not allowed)
            return Ok(Inner::Remote {
                ipc,
                events: std::sync::Mutex::new(None),
            });
        }
        let cfg: Config = serde_json::from_value(v)
            .map_err(|e| Error::new(Kind::Invalid, format!("config: {e}")))?;
        Client::new(cfg).map(Inner::Local)
    }))
    .unwrap_or_else(|_| Err(Error::new(Kind::Invalid, "internal panic")));
    match r {
        Ok(inner) => Box::into_raw(Box::new(PorttiClient { inner })),
        Err(e) => {
            if !err_out.is_null() {
                // SAFETY: checked non-NULL; caller owns the slot.
                unsafe { *err_out = envelope(Err(e)) };
            }
            std::ptr::null_mut()
        }
    }
}

/// Run `method` with JSON `args_json` (NULL = `{}`). Returns an envelope.
///
/// # Safety
/// `c` must come from `portti_client_new` and not be freed; strings NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn portti_client_call(
    c: *const PorttiClient,
    method: *const c_char,
    args_json: *const c_char,
) -> *mut c_char {
    guard(|| {
        if c.is_null() {
            return Err(Error::new(Kind::Invalid, "client is NULL"));
        }
        let m = unsafe { arg(method, "method") }?;
        let args: Value = if args_json.is_null() {
            json!({})
        } else {
            serde_json::from_str(unsafe { arg(args_json, "args") }?)
                .map_err(|e| Error::new(Kind::Invalid, format!("args: {e}")))?
        };
        // SAFETY: valid handle per contract; PorttiClient is Sync.
        unsafe { &*c }.call(m, &args)
    })
}

/// Free a string returned by this library.
///
/// # Safety
/// `s` must come from this library (or be NULL), freed once.
#[no_mangle]
pub unsafe extern "C" fn portti_string_free(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: produced by CString::into_raw above.
        drop(unsafe { CString::from_raw(s) });
    }
}

/// Free a client.
///
/// # Safety
/// `c` from `portti_client_new` (or NULL), freed once, no call in flight.
#[no_mangle]
pub unsafe extern "C" fn portti_client_free(c: *mut PorttiClient) {
    if !c.is_null() {
        // SAFETY: produced by Box::into_raw above.
        drop(unsafe { Box::from_raw(c) });
    }
}
