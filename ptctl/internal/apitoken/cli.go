package apitoken

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"
)

// Main is a service's `token` subcommand, run on the host (as the user the
// service runs as): it works on the store file directly, also while the
// service runs.
//
//	token create -role R -name N [-expires 720h]   the token on stdout (only there)
//	token list
//	token delete ID
//	token verify [-role R] [-name N]               token on stdin; exit 0 if it works (and is R, named N)
//
// Every subcommand takes -data DIR (the service's data directory).
func Main(prog string, args []string, defaultData string, roles []string, stdin io.Reader, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintf(stderr, "usage: %s token create|list|delete|verify [-data DIR] ...\n", prog)
		return 2
	}
	if len(args) == 0 {
		return usage()
	}
	cmd, args := args[0], args[1:]
	fs := flag.NewFlagSet(prog+" token "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", defaultData, "data directory")
	role := fs.String("role", "", "role: "+strings.Join(roles, ", "))
	name := fs.String("name", "", "name (who or what holds it)")
	expires := fs.Duration("expires", 0, "lifetime (0: until revoked)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "%s token %s: %v\n", prog, cmd, err)
		return 1
	}
	s, err := Open(filepath.Join(*data, "tokens.json"), roles...)
	if err != nil {
		return fail(err)
	}
	now := time.Now()
	switch cmd {
	case "create":
		if fs.NArg() != 0 {
			return usage()
		}
		var exp *time.Time
		if *expires < 0 {
			return fail(errors.New("-expires must not be negative"))
		}
		if *expires > 0 {
			e := now.Add(*expires)
			exp = &e
		}
		t, secret, err := s.Create(*name, *role, "host", exp, now)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, secret)
		fmt.Fprintf(stderr, "issued %s (%s, role %s)\n", t.ID, t.Name, t.Role)
	case "list":
		list, err := s.List()
		if err != nil {
			return fail(err)
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tROLE\tNAME\tCREATED\tBY\tEXPIRES\tLAST USED")
		ts := func(t *time.Time) string {
			if t == nil {
				return "-"
			}
			return t.UTC().Format(time.RFC3339)
		}
		for _, t := range list {
			e := ts(t.ExpiresAt)
			if t.Expired(now) {
				e += " (expired)"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", t.ID, t.Role, t.Name, ts(&t.CreatedAt), t.CreatedBy, e, ts(t.LastUsed))
		}
		tw.Flush()
	case "delete":
		if fs.NArg() != 1 || !ValidID(fs.Arg(0)) {
			return usage()
		}
		t, found, err := s.Delete(fs.Arg(0), nil)
		if err != nil {
			return fail(err)
		}
		if !found {
			return fail(ErrUnknown)
		}
		fmt.Fprintf(stderr, "revoked %s (%s, role %s)\n", t.ID, t.Name, t.Role)
	case "verify":
		line, err := bufio.NewReader(io.LimitReader(stdin, 4096)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fail(err)
		}
		t, err := s.Verify(strings.TrimSpace(line), now)
		if err != nil {
			return fail(err)
		}
		if *role != "" && t.Role != *role {
			return fail(fmt.Errorf("%s has role %s, not %s", t.ID, t.Role, *role))
		}
		if *name != "" && t.Name != *name {
			return fail(fmt.Errorf("%s is named %q, not %q", t.ID, t.Name, *name))
		}
		fmt.Fprintln(stdout, t.ID)
	default:
		return usage()
	}
	return 0
}

// Run is Main on the process's own arguments and streams; it returns
// false when os.Args is not a token subcommand.
func Run(defaultData string, roles []string) bool {
	if len(os.Args) < 2 || os.Args[1] != "token" {
		return false
	}
	os.Exit(Main(filepath.Base(os.Args[0]), os.Args[2:], defaultData, roles, os.Stdin, os.Stdout, os.Stderr))
	return true
}
