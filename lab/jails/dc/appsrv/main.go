// appsrv — a stand-in private application for the Private Access lab.
//
//	HTTP :80   "wiki": who is asking (source address, Host, headers ptproxy adds)
//	TCP  :5432 "db":   a line-echo service, to exercise L4 access
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
)

func main() {
	httpAddr := flag.String("http", ":80", "HTTP listen address")
	tcpAddr := flag.String("tcp", ":5432", "line-echo listen address")
	flag.Parse()
	host, _ := os.Hostname()

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "portti private app \"wiki\" on %s\nsource: %s\nhost: %s\npath: %s\n", host, r.RemoteAddr, r.Host, r.URL.Path)
		var hs []string
		for k := range r.Header {
			hs = append(hs, k)
		}
		sort.Strings(hs)
		for _, k := range hs {
			fmt.Fprintf(w, "header %s: %s\n", k, strings.Join(r.Header[k], ", "))
		}
		log.Printf("http %s %s %s", r.RemoteAddr, r.Method, r.URL)
	})
	go func() { log.Fatal(http.ListenAndServe(*httpAddr, nil)) }()

	l, err := net.Listen("tcp", *tcpAddr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("appsrv on %s: http %s, echo %s", host, *httpAddr, *tcpAddr)
	for {
		c, err := l.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			log.Printf("tcp %s", c.RemoteAddr())
			fmt.Fprintf(c, "portti db on %s ready (you are %s)\n", host, c.RemoteAddr())
			sc := bufio.NewScanner(c)
			for sc.Scan() {
				fmt.Fprintf(c, "echo: %s\n", sc.Text())
			}
		}(c)
	}
}
