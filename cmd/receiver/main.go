package main

import (
	"flag"
	"fmt"
	"log"
	"winlock/internal/telemetry"
)

func main() {
	dir := flag.String("state", "winlock-state", "private receiver state directory")
	address := flag.String("init", "", "create a NEW directory and authority for private IP:port")
	invite := flag.String("invite", "", "create a ten-minute single-use invitation file")
	label := flag.String("label", "", "new device display label")
	fixture := flag.Bool("fixture", false, "mark device permanently as a fixture")
	peers := flag.Bool("peers", false, "allow peer addresses, PIDs and image names")
	rotate := flag.String("rotate", "", "existing device ID for an invitation to replace its key")
	revoke := flag.String("revoke", "", "permanently revoke device ID")
	serve := flag.Bool("serve", false, "listen on the configured address")
	flag.Parse()
	n := 0
	for _, x := range []bool{*address != "", *invite != "", *revoke != "", *serve} {
		if x {
			n++
		}
	}
	if n != 1 || flag.NArg() != 0 || (*rotate != "" && (*invite == "" || *label != "" || *fixture || *peers)) {
		flag.Usage()
		return
	}
	if *address != "" {
		if err := telemetry.Init(*dir, *address); err != nil {
			log.Fatal(err)
		}
	}
	r, err := telemetry.Open(*dir)
	if err != nil {
		log.Fatal(err)
	}
	defer r.DB.Close()
	switch {
	case *invite != "":
		id, err := r.Invite(*invite, *label, *rotate, *peers, *fixture)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(id)
	case *revoke != "":
		if err = r.Revoke(*revoke); err != nil {
			log.Fatal(err)
		}
	case *serve:
		server, err := r.Server()
		if err != nil {
			log.Fatal(err)
		}
		log.Print("Receiving telemetry at ", server.Addr)
		log.Fatal(server.ListenAndServeTLS("", ""))
	}
}
