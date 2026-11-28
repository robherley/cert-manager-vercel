package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/robherley/cert-manager-vercel/internal/auth"
	"github.com/robherley/cert-manager-vercel/internal/vercel"
	"github.com/robherley/cert-manager-vercel/internal/webhook"
)

const (
	listenAddr          = ":8443"
	authRefreshInterval = 5 * time.Minute
	shutdownTimeout     = 10 * time.Second
)

func run(ctx context.Context) error {
	token := strings.TrimSpace(os.Getenv("VERCEL_TOKEN"))
	if token == "" {
		return errors.New("VERCEL_TOKEN is required")
	}
	teamID := strings.TrimSpace(os.Getenv("VERCEL_TEAM_ID"))

	authorizer, err := auth.Load(ctx)
	if err != nil {
		return err
	}

	certFile := cmp.Or(os.Getenv("TLS_CERT_FILE"), "/tls/tls.crt")
	keyFile := cmp.Or(os.Getenv("TLS_KEY_FILE"), "/tls/tls.key")
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		return err
	}

	server := &http.Server{
		Handler: webhook.New(authorizer, vercel.NewClient(token, teamID)),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// Loaded per handshake so that a renewed certificate is picked up.
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				cert, err := tls.LoadX509KeyPair(certFile, keyFile)
				return &cert, err
			},
			// The authorizer verifies the front proxy's client certificate
			// itself. Kubelet probes present none.
			ClientAuth: tls.RequestClientCert,
		},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	slog.Info("listening", "addr", listener.Addr())

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	var shutdownErr error
	wg.Go(func() { authorizer.Run(ctx, authRefreshInterval) })
	wg.Go(func() {
		<-ctx.Done()
		slog.Info("shutting down", "cause", context.Cause(ctx))
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		shutdownErr = server.Shutdown(shutdownCtx)
	})

	err = server.ServeTLS(listener, "", "")
	cancel()
	wg.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return errors.Join(err, shutdownErr)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		slog.Error("server failed", "error", err)
		os.Exit(1)
	}
}
