// Package core wraps the Rust portti client core (client/core) through its C ABI.
//
// Build with client/build.sh: it builds the core (cargo), then links it
// statically and stamps LibHash with the library's SHA-256. The stamp is not
// cosmetic: Go's build cache does not see the .a's contents, so without a
// changed -ldflags a rebuilt core would silently not be relinked.
package core

/*
#cgo CFLAGS: -I${SRCDIR}/../../core/include
#cgo LDFLAGS: ${SRCDIR}/../../core/target/release/libportti_client_core.a
#cgo linux LDFLAGS: -lm -ldl -lpthread -lrt -lgcc_s
#cgo freebsd LDFLAGS: -lm -lpthread -lrt -lgcc_s -lutil -lexecinfo
#include <stdlib.h>
#include "portti_client.h"
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"unsafe"
)

// Error is the core's error envelope.
type Error struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Kind + ": " + e.Message }

// IsKind reports whether err is a core error of the given kind (e.g. "login_needed").
func IsKind(err error, kind string) bool {
	var e *Error
	return errors.As(err, &e) && e.Kind == kind
}

type envelope struct {
	OK    json.RawMessage `json:"ok"`
	Error *Error          `json:"error"`
}

func decode(p *C.char, out any) error {
	if p == nil {
		return errors.New("core: no result (out of memory?)")
	}
	defer C.portti_string_free(p)
	var env envelope
	if err := json.Unmarshal([]byte(C.GoString(p)), &env); err != nil {
		return fmt.Errorf("core: bad envelope: %w", err)
	}
	if env.Error != nil {
		return env.Error
	}
	if out != nil {
		return json.Unmarshal(env.OK, out)
	}
	return nil
}

func Version() string { return C.GoString(C.portti_core_version()) }

// LibHash is the SHA-256 (prefix) of the core library linked in; set by build.sh.
var LibHash = "unstamped"

// Config mirrors the core's config JSON.
type Config struct {
	Portal         string `json:"portal"`
	CAPath         string `json:"ca_path,omitempty"`
	CAPEM          string `json:"ca_pem,omitempty"`
	StatePath      string `json:"state_path"`
	DevicePath     string `json:"device_path,omitempty"`
	WgIf           string `json:"wg_if,omitempty"`
	OrgID          string `json:"org_id,omitempty"` // the org this client is installed for (an id)
	AllowPlainHTTP bool   `json:"allow_plain_http,omitempty"`
}

type Client struct{ p *C.PorttiClient }

// New embeds the core in this process (it then needs root for tunnel work).
func New(cfg Config) (*Client, error) {
	b, _ := json.Marshal(cfg)
	return newFrom(b)
}

// Connect talks to a running portti-agent: same methods, plus "next_event".
func Connect(agentSocket string) (*Client, error) {
	b, _ := json.Marshal(map[string]string{"agent_socket": agentSocket})
	return newFrom(b)
}

func newFrom(b []byte) (*Client, error) {
	cs := C.CString(string(b))
	defer C.free(unsafe.Pointer(cs))
	var errp *C.char
	p := C.portti_client_new(cs, &errp)
	if p == nil {
		return nil, decode(errp, nil)
	}
	c := &Client{p: p}
	runtime.SetFinalizer(c, (*Client).Close)
	return c, nil
}

// Call runs a core method with JSON-encodable args and decodes the result into out.
func (c *Client) Call(method string, args any, out any) error {
	if c.p == nil {
		return errors.New("core: client closed")
	}
	cm := C.CString(method)
	defer C.free(unsafe.Pointer(cm))
	var ca *C.char
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			return err
		}
		ca = C.CString(string(b))
		defer C.free(unsafe.Pointer(ca))
	}
	return decode(C.portti_client_call(c.p, cm, ca), out)
}

func (c *Client) Close() {
	if c.p != nil {
		C.portti_client_free(c.p)
		c.p = nil
	}
}
