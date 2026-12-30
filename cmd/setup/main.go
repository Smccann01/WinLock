package main

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
)

//go:embed payload
var embedded embed.FS
var manifestID string

func main() {
	source, _ := fs.Sub(embedded, "payload")
	b, err := decode(source, manifestID)
	if err == nil {
		fmt.Println("WinLock setup", b.meta.Version, "· payload hashes verified")
		if len(os.Args) == 2 && os.Args[1] == "verify-package" {
			return
		}
		err = platform(b, os.Args[1:])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
