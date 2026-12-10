package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/nodeagent"
)

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func main() {
	cfg := nodeagent.ConfigFromEnv()
	if !fileExists(cfg.CACertPath) || !fileExists(cfg.ServerCertPath) || !fileExists(cfg.ServerKeyPath) {
		fmt.Fprintln(os.Stderr, "FATAL: mTLS certificates missing")
		os.Exit(1)
	}

	tlsCfg, err := nodeagent.BuildTLSConfig(cfg.CACertPath, cfg.ServerCertPath, cfg.ServerKeyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: %v\n", err)
		os.Exit(1)
	}

	addr := fmt.Sprintf("%s:%d", cfg.BindHost, cfg.BindPort)
	ln, err := nodeagent.ListenTLS(addr, tlsCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: listen %s: %v\n", addr, err)
		os.Exit(1)
	}

	srv := &http.Server{
		Handler:           nodeagent.New(cfg),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "FATAL: serve: %v\n", err)
		os.Exit(1)
	}
}
