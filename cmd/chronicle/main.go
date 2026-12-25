// Command chronicle runs the Chronicle evidence-timeline server.
//
// Policy (plan D-6): the listener binds loopback only; the flag parser rejects
// any non-loopback host before the socket is opened. All data is synthetic in
// this milestone; no outbound network code paths exist in the binary.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"chronicle/internal/sqlite"
	"chronicle/internal/store"
	"chronicle/internal/web"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

// run holds the former main body, extracted for in-process testing (C12).
// Observable behavior is preserved: the same stderr messages and exit codes
// (0 success, 1 fatal error, 2 flag-parse error) as before the seam.
func run(args []string) int {
	log.SetPrefix("chronicle: ")
	log.SetFlags(0)

	var (
		addr            string
		dbPath          string
		readOnly        bool
		actor           string
		airlockManifest string
		airlockRoot     string
	)
	fs := flag.NewFlagSet("chronicle", flag.ContinueOnError)
	fs.StringVar(&addr, "addr", "127.0.0.1:8765", "listen address (loopback only)")
	fs.BoolVar(&readOnly, "read-only", false, "open the database read-only (writes return 405)")
	fs.StringVar(&dbPath, "db", "chronicle.db", "SQLite database path")
	fs.StringVar(&actor, "actor", "analyst", "audit_log actor for writes")
	fs.StringVar(&airlockManifest, "airlock-manifest", "", "verify an Airlock coreutils-format checksum manifest against a file tree and exit (0 pass, 1 fail); off by default (C11)")
	fs.StringVar(&airlockRoot, "airlock-root", "", "root directory that manifest relative paths resolve against (default: directory containing the manifest)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	// C11: optional Airlock manifest integration, flag-gated and off by
	// default. When -airlock-manifest is set, verify the manifest against the
	// file tree and exit; the HTTP server never starts in this mode.
	if airlockManifest != "" {
		return runAirlockVerify(airlockManifest, airlockRoot)
	}

	if err := checkLoopback(addr); err != nil {
		log.Print(err)
		return 1
	}

	st, err := store.Open(store.Options{
		Path:     dbPath,
		ReadOnly: readOnly,
		Actor:    actor,
	})
	if err != nil {
		log.Print(err)
		return 1
	}
	defer st.Close()

	srv, err := web.New(st)
	if err == nil {
		// C03: byte-preserved originals live next to the DB, in an evidence dir.
		srv.SetEvidenceDir(filepath.Join(filepath.Dir(dbPath), "evidence"))
	}
	if err != nil {
		log.Print(err)
		return 1
	}

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("listening on http://%s (db=%s read-only=%t sqlite=%s)",
			addr, dbPath, readOnly, sqlite.Version())
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			log.Print(err)
			return 1
		}
	case <-ctx.Done():
		log.Print("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown: %v", err)
		}
	}
	return 0
}

// checkLoopback rejects non-loopback bind hosts (plan D-6).
func checkLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid addr %q: %w", addr, err)
	}
	if host == "" { // ":8765" binds all interfaces — reject.
		return errors.New("refusing to bind all interfaces; use 127.0.0.1 or [::1]")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// Allow the literal name "localhost" only.
		if host == "localhost" {
			return nil
		}
		return fmt.Errorf("refusing non-loopback host %q", host)
	}
	if !ip.IsLoopback() {
		return fmt.Errorf("refusing non-loopback address %q (plan D-6)", addr)
	}
	return nil
}
