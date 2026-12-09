// shepherd — security without identification.
//
// An identity-less (zero-knowledge) IAM, software firewall, API rate
// limiter, block-key generator, magic-link issuer and enhancing
// reverse-proxy gateway in a single standard-library-only Go binary.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/azzurrotech/shepherd/internal/authkeys"
	"github.com/azzurrotech/shepherd/internal/config"
	"github.com/azzurrotech/shepherd/internal/server"
	"github.com/azzurrotech/shepherd/internal/version"
)

func main() {
	configPath := flag.String("config", "shepherd.json", "path to the shepherd.json configuration file")
	initOnly := flag.Bool("init", false, "generate a fresh configuration file and print a bootstrap admin key, then exit")
	tlsCert := flag.String("tls-cert", "", "TLS certificate file (enables HTTPS when set together with -tls-key)")
	tlsKey := flag.String("tls-key", "", "TLS private key file")
	openAPIPath := flag.String("openapi", "openapi/openapi.json", "path to the OpenAPI document served at /openapi.json")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("shepherd", version.Version)
		return
	}

	if *initOnly {
		if err := initConfig(*configPath); err != nil {
			log.Fatalf("shepherd: %v", err)
		}
		return
	}

	cfg, err := config.Load(*configPath)
	if errors.Is(err, config.ErrMissingFile) {
		log.Fatalf("shepherd: no configuration at %q — run `shepherd --init` first (or copy shepherd.example.json to %s)", *configPath, *configPath)
	}
	if err != nil {
		log.Fatalf("shepherd: %v", err)
	}

	srv, err := server.New(cfg, *openAPIPath)
	if err != nil {
		log.Fatalf("shepherd: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      75 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		var err error
		if *tlsCert != "" && *tlsKey != "" {
			log.Printf("shepherd %s listening on %s (TLS)", version.Version, cfg.Listen)
			err = httpSrv.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			log.Printf("shepherd %s listening on %s", version.Version, cfg.Listen)
			err = httpSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("shepherd: server: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	log.Print("shepherd: stopped")
}

// initConfig writes a fresh baseline configuration (auto-generated secret,
// file mode 0600) and prints a bootstrap admin key exactly once.
func initConfig(path string) error {
	cfg := config.Default()
	secret, err := config.NewSecret()
	if err != nil {
		return err
	}
	cfg.Secret = secret
	if err := cfg.Save(path); err != nil {
		return err
	}
	mgr := authkeys.NewManager(secret)
	key, _, err := mgr.Issue([]string{authkeys.ScopeAdmin}, 0) // no expiry
	if err != nil {
		return err
	}
	fmt.Println("shepherd: wrote configuration to " + path)
	fmt.Println("shepherd: bootstrap admin key (shown once, store it safely):")
	fmt.Println("  " + key)
	return nil
}
