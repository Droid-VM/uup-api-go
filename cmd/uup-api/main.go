package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	uup "uup-api-go"
)

const usage = `uup-api serve [-listen 127.0.0.1:8080] [-data DIR] [-ticket-file FILE] [-locations-dir DIR]
uup-api import-fileinfo [-data DIR] [-id UUID[_rev.N]] FILE.json
uup-api import-sync [-data DIR] [-arch arm64] [-build 26100.1] [-ring Retail] RESPONSE.xml
uup-api import-pack [-data DIR] -id UPDATE -lang LANG -edition EDITION COMPDB.xml [...]

The data directory can be an existing UUP database with fileinfo/full, fileinfo/metadata and packs.
Use noLinks=1 to query file metadata without contacting Windows Update.`

func run(args []string) error {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		fmt.Println(usage)
		return nil
	}
	if len(args) == 0 {
		return errors.New(usage)
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	dir := f.String("data", "data", "UUP database directory (fileinfo/full, fileinfo/metadata, packs)")
	var addr, ticket, locations, dns, cors, id, lang, edition, arch, build, ring string
	switch args[0] {
	case "serve":
		f.StringVar(&addr, "listen", "127.0.0.1:8080", "HTTP listen address")
		f.StringVar(&dns, "dns", "", "optional DNS server (IP or IP:port) for FE3 connections")
		f.StringVar(&locations, "locations-dir", "", "optional private directory of authorized FE3 <update-id>.xml link responses")
		f.StringVar(&ticket, "ticket-file", "", "owner-only file containing an authorized Windows Update device ticket")
		f.StringVar(&cors, "cors-origin", "", "allowed browser origin for online requests")
	case "import-sync":
		f.StringVar(&arch, "arch", "arm64", "architecture of the scanned profile")
		f.StringVar(&build, "build", "26100.1", "client build used in the scan")
		f.StringVar(&ring, "ring", "Retail", "scan ring")
	case "import-pack":
		f.StringVar(&id, "id", "", "update identifier with revision")
		f.StringVar(&lang, "lang", "", "language")
		f.StringVar(&edition, "edition", "", "edition")
	case "import-fileinfo":
		f.StringVar(&id, "id", "", "update identifier (defaults to input filename without .json)")
	default:
		return errors.New("unknown command: " + args[0])
	}
	if e := f.Parse(args[1:]); e != nil {
		return e
	}
	db, e := uup.OpenStore(*dir)
	if e != nil {
		return e
	}
	switch args[0] {
	case "serve":
		if f.NArg() != 0 {
			return errors.New("unexpected arguments")
		}
		c, e := uup.NewClient(ticket)
		if e != nil {
			return e
		}
		if dns != "" {
			if e = c.SetDNS(dns); e != nil {
				return e
			}
		}
		c.LocationsDir = locations
		srv := http.Server{Addr: addr, Handler: uup.NewServer(db, c, cors), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		go func() {
			<-ctx.Done()
			t, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			_ = srv.Shutdown(t)
		}()
		fmt.Fprintln(os.Stderr, "UUP API listening on", addr)
		if e = srv.ListenAndServe(); errors.Is(e, http.ErrServerClosed) {
			return nil
		}
		return e
	case "import-pack":
		return db.ImportPack(strings.ToLower(id), strings.ToLower(lang), strings.ToUpper(edition), f.Args())
	default:
		if f.NArg() != 1 {
			return errors.New("expected one metadata file")
		}
		file, e := os.Open(f.Arg(0))
		if e != nil {
			return e
		}
		defer file.Close()
		b, e := io.ReadAll(io.LimitReader(file, (64<<20)+1))
		if e != nil {
			return e
		}
		if len(b) > 64<<20 {
			return errors.New("metadata exceeds size limit")
		}
		if args[0] == "import-sync" {
			p, e := uup.ParseProfile(url.Values{"arch": {arch}, "build": {build}, "ring": {ring}}, "")
			if e != nil {
				return e
			}
			if p.Arch == "all" {
				return errors.New("import requires a single architecture")
			}
			n, e := db.ImportSync(b, p)
			if e == nil {
				fmt.Printf("Imported %d updates\n", n)
			}
			return e
		}
		var u uup.Update
		if e = json.Unmarshal(b, &u); e != nil {
			return e
		}
		if id == "" {
			id = strings.TrimSuffix(filepath.Base(file.Name()), ".json")
		}
		_, e = db.Save(strings.ToLower(id), &u)
		return e
	}
}
func main() {
	if e := run(os.Args[1:]); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "uup-api:", e)
		os.Exit(1)
	}
}
