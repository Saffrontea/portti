// ptclient — provisional CLI front end over the Rust portti client core (cgo).
// The logic lives in the core; this only parses flags and prints.
//
//	ptclient login [-user NAME]   password from $PORTTI_PASSWORD or the terminal
//	ptclient session | status | logout | version
//	ptclient watch                print the agent's events (login needed, renewals, changes)
//	ptclient run [-every 30s]     -local only: keep the session alive here (the agent does it otherwise)
//	ptclient enroll CODE [-no-up] enroll this device (key pair made by the core)
//	ptclient device | up | down   the enrolled device and its tunnel (root)
//	ptclient sync                 pull the direct (peer-to-peer) configuration now
//	ptclient apps                 private apps: how each is reached now, or why not
//	-json                        print the core's raw result
//
// By default it talks to portti-agent (-agent SOCKET); -local embeds the core
// instead (root; no privilege separation).
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"portti/client/cli/core"
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("ptclient: ")
	if len(os.Args) < 2 {
		usage()
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet("ptclient", flag.ExitOnError)
	dir := envOr("PORTTI_DIR", "/usr/local/etc/portti")
	portal := fs.String("portal", envOr("PORTTI_PORTAL", "login.portti"), "gateway portal host")
	ca := fs.String("ca", envOr("PORTTI_CA", "/usr/local/share/certs/portti-root.pem"), "portti root CA (PEM)")
	state := fs.String("state", filepath.Join(dir, "client.json"), "token state file")
	user := fs.String("user", os.Getenv("USER"), "user name (login)")
	every := fs.Duration("every", 30*time.Second, "check interval (run)")
	raw := fs.Bool("json", false, "print the core's raw JSON result")
	noUp := fs.Bool("no-up", false, "enroll only, do not bring the tunnel up")
	wgIf := fs.String("wg-if", envOr("PORTTI_WG_IF", "wg0"), "tunnel interface (-local)")
	orgID := fs.String("org-id", envOr("PORTTI_ORG_ID", ""), "the org this client is installed for, an org id (-local; the agent has --org-id)")
	agentSock := fs.String("agent", envOr("PORTTI_AGENT", "/var/run/portti/agent/agent.sock"), "portti-agent socket")
	local := fs.Bool("local", false, "embed the core instead of using portti-agent")
	var pos []string
	if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
		pos = append(pos, os.Args[2]) // enroll CODE [flags]
		fs.Parse(os.Args[3:])
	} else {
		fs.Parse(os.Args[2:])
	}

	if cmd == "version" {
		fmt.Printf("ptclient (core %s, lib sha256 %s)\n", core.Version(), core.LibHash)
		return
	}
	var c *core.Client
	var err error
	if *local {
		c, err = core.New(core.Config{Portal: *portal, CAPath: *ca, StatePath: *state, WgIf: *wgIf, OrgID: *orgID})
	} else {
		c, err = core.Connect(*agentSock)
	}
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()

	show := func(v map[string]any, human func(map[string]any)) {
		if *raw {
			b, _ := json.MarshalIndent(v, "", "  ")
			fmt.Println(string(b))
			return
		}
		human(v)
	}
	var out map[string]any
	switch cmd {
	case "login":
		if err = c.Call("login", map[string]string{"user": *user, "password": password()}, &out); err == nil {
			err = c.Call("session", nil, &out)
			show(out, func(v map[string]any) {
				fmt.Printf("session: %v on %v, %vs\n", v["user"], v["channel"], orDash(v["expires_in"]))
			})
		}
	case "session":
		if err = c.Call("session", nil, &out); err == nil {
			show(out, func(v map[string]any) {
				fmt.Printf("session: %v on %v, %vs\n", v["user"], v["channel"], orDash(v["expires_in"]))
			})
		}
	case "status":
		if err = c.Call("status", nil, &out); err == nil {
			show(out, printStatus)
		}
	case "logout":
		err = c.Call("logout", nil, nil)
	case "run":
		if !*local {
			log.Fatal("the agent keeps the session alive itself; use `ptclient watch` (or -local run)")
		}
		run(c, *every)
	case "watch":
		watch(c)
	case "enroll":
		if len(pos) != 1 {
			usage()
		}
		if err = c.Call("enroll", map[string]any{"code": pos[0], "up": !*noUp}, &out); err == nil {
			show(out, func(v map[string]any) {
				d, _ := v["device"].(map[string]any)
				who := d["user"]
				if who == "" || who == nil {
					who = "(app connector)"
				}
				fmt.Printf("enrolled: %v of org %v (%v) as %v, gateway %v via %v\n", who, d["org_name"], d["org_id"], d["address"], d["gateway"], d["endpoint"])
				if t, ok := v["tunnel"].(map[string]any); ok {
					fmt.Printf("tunnel: %v up (%v), default via %v\n", t["interface"], t["backend"], t["default_via"])
				}
			})
		}
	case "device":
		if err = c.Call("device", nil, &out); err == nil {
			show(out, func(v map[string]any) {
				d, _ := v["device"].(map[string]any)
				t, _ := v["tunnel"].(map[string]any)
				fmt.Printf("device: %v of org %v (%v) as %v, gateway %v via %v, key %v\n", d["user"], d["org_name"], d["org_id"], d["address"], d["gateway"], d["endpoint"], d["public_key"])
				hs := any(nil)
				if w, ok := t["wg"].(map[string]any); ok {
					if ps, ok := w["peers"].([]any); ok && len(ps) > 0 {
						if p, ok := ps[0].(map[string]any); ok {
							hs = p["last_handshake"]
						}
					}
				}
				fmt.Printf("tunnel: %v %v up=%v last_handshake=%v\n", orDash(t["backend"]), orDash(t["interface"]), t["up"], orDash(hs))
				printDirect(t["direct"])
			})
		}
	case "sync":
		if err = c.Call("sync_direct", nil, &out); err == nil {
			show(out, func(v map[string]any) {
				fmt.Printf("direct: changed=%v version=%v\n", v["changed"], v["version"])
				if sw, ok := v["switched"].([]any); ok {
					for _, x := range sw {
						if m, ok := x.(map[string]any); ok {
							fmt.Printf("direct: peer %v now on %v\n", m["peer"], m["path"])
						}
					}
				}
			})
		}
	case "apps":
		if err = c.Call("apps", nil, &out); err == nil {
			show(out, func(v map[string]any) {
				as, _ := v["apps"].([]any)
				if len(as) == 0 {
					fmt.Println("no private apps for this device")
				}
				for _, x := range as {
					a, _ := x.(map[string]any)
					fmt.Printf("%-10v %-12v %v\n", a["name"], a["state"], appWords(a))
				}
			})
		}
	case "up", "down":
		if err = c.Call(cmd, nil, &out); err == nil {
			show(out, func(v map[string]any) {
				fmt.Printf("%s: %v %v, default via %v\n", cmd, v["backend"], v["interface"], orDash(v["default_via"]))
			})
		}
	default:
		usage()
	}
	if err != nil {
		if core.IsKind(err, "login_needed") {
			log.Fatal("login needed: run `ptclient login`")
		}
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: ptclient login|session|status|logout|watch|version|enroll CODE|device|up|down\n  [-agent SOCKET | -local [-state FILE] [-wg-if IF] [-portal HOST] [-ca FILE]] [-user NAME] [-no-up] [-json]")
	os.Exit(2)
}

// orDash prints JSON null / missing as "-", and whole numbers without an exponent.
// appWords explains an app's state to a person (the core gives codes).
func appWords(a map[string]any) string {
	reason, _ := a["reason"].(string)
	switch a["state"] {
	case "inspected":
		return "通常経路（gateway 経由・検査あり）"
	case "direct":
		return "直接接続（P2P）"
	case "relay":
		return "中継（暗号化・中身は中継に見えない）: 直接接続できないため"
	}
	words := map[string]string{
		"tunnel_down":         "トンネルが切れています",
		"no_connector":        "このアプリへの接続先がありません",
		"connector_not_seen":  "接続先（connector）がまだオンラインになっていません",
		"trying_direct":       "直接接続を試しています",
		"trying_relay":        "直接接続できないため、中継に切り替えています",
		"p2p_failed_no_relay": "直接接続できません（このアプリは管理者により中継が許可されていません）",
		"relay_failed":        "直接接続も中継もできません",
	}
	if w, ok := words[reason]; ok {
		return w
	}
	return reason
}

// printDirect: one line per direct peer — which path, and whether a session
// is up on it (down = the app is unreachable, never silently re-routed).
func printDirect(v any) {
	d, ok := v.(map[string]any)
	if !ok {
		return
	}
	if pr, ok := d["probes"].(map[string]any); ok {
		fmt.Printf("probes: via %v port %v  pings sent %v answered %v  pongs accepted %v refused %v  targets %v\n",
			pr["io"], orDash(pr["port"]), orDash(pr["pings_sent"]), orDash(pr["pings_answered"]), orDash(pr["pongs_accepted"]), orDash(pr["pongs_refused"]), pr["targets"])
	}
	ps, _ := d["peers"].([]any)
	for _, x := range ps {
		p, _ := x.(map[string]any)
		now, _ := p["now"].(map[string]any)
		state := "down"
		if now["up"] == true {
			state = "up"
		}
		relay := "no relay"
		if r, _ := p["relay"].(string); r != "" {
			relay = "relay allowed"
		}
		fmt.Printf("direct: %v  path=%v %s via %v  last packet %vs ago  (%s)  %v\n",
			p["name"], orDash(now["path"]), state, orDash(now["endpoint"]), orDash(now["last_rx_age"]), relay, p["allowed_ips"])
	}
}

func orDash(v any) any {
	switch n := v.(type) {
	case nil:
		return "-"
	case float64:
		if n == float64(int64(n)) {
			return int64(n)
		}
	}
	return v
}

func printStatus(v map[string]any) {
	fmt.Printf("gateway: org=%v (%v) channel=%v user=%v level=%v expires_in=%v\n", orDash(v["org"]), orDash(v["org_name"]), orDash(v["channel"]), orDash(v["user"]), orDash(v["level"]), orDash(v["expires_in"]))
	if e, ok := v["enrolled_org"].(map[string]any); ok {
		fmt.Printf("device: enrolled in org %v (%v)\n", e["name"], e["id"])
	}
	if o := v["installed_org"]; o != nil {
		fmt.Printf("client: installed for org %v\n", o)
	}
	if n, ok := v["needed"].(map[string]any); ok {
		fmt.Printf("gateway: a login is needed for %v\n", n["host"])
	}
	if l, ok := v["local"].(map[string]any); ok {
		fmt.Printf("local: user=%v identity token %vs, IdP session %vs\n", l["user"], l["identity_expires_in"], l["idp_session_expires_in"])
	} else {
		fmt.Println("local: not logged in")
	}
}

// watch prints the agent's events as they come.
func watch(c *core.Client) {
	for {
		var r struct {
			Event map[string]any `json:"event"`
		}
		if err := c.Call("next_event", map[string]int{"timeout_ms": 60000}, &r); err != nil {
			log.Fatal(err)
		}
		e := r.Event
		if e == nil {
			continue
		}
		switch e["type"] {
		case "changed":
			log.Printf("changed by %v", e["by"])
		case "app":
			log.Printf("app %v: %v — %v", e["name"], e["state"], appWords(e))
		case "tick":
			msg := fmt.Sprint(e["action"])
			if n, ok := e["needed"].(map[string]any); ok && e["action"] == "login_needed" {
				msg = fmt.Sprintf("login needed for %v: run `ptclient login`", n["host"])
			}
			if e["action"] == "error" {
				msg = fmt.Sprintf("error: %v", e["error"])
			}
			log.Print(msg)
		default:
			log.Print(e)
		}
	}
}

// run calls the core's keep-alive step and reports only changes.
func run(c *core.Client, every time.Duration) {
	last := ""
	for {
		var t map[string]any
		margin := int(2*every/time.Second) + 30
		if err := c.Call("tick", map[string]int{"margin": margin}, &t); err != nil {
			log.Print(err)
		} else {
			a, _ := t["action"].(string)
			msg := a
			if a == "login_needed" {
				if n, ok := t["needed"].(map[string]any); ok {
					msg = fmt.Sprintf("login_needed (%v): run `ptclient login`", n["host"])
				}
			}
			if a == "error" {
				msg = fmt.Sprintf("error: %v", t["error"])
			}
			if msg != last || a == "renewed" {
				log.Print(msg)
				last = msg
			}
		}
		time.Sleep(every)
	}
}

// password reads $PORTTI_PASSWORD or a line from the terminal without echo.
func password() string {
	if p := os.Getenv("PORTTI_PASSWORD"); p != "" {
		return p
	}
	fmt.Fprint(os.Stderr, "password: ")
	if tty, err := os.Open("/dev/tty"); err == nil {
		defer tty.Close()
		stty := func(arg string) { c := exec.Command("stty", arg); c.Stdin = tty; c.Run() }
		stty("-echo")
		defer func() { stty("echo"); fmt.Fprintln(os.Stderr) }()
		line, _ := bufio.NewReader(tty).ReadString('\n')
		return strings.TrimRight(line, "\r\n")
	}
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimRight(line, "\r\n")
}
