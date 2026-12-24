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
	"strings"
	"syscall"
	"time"

	"github.com/homebrew-fat-ice/hfut-llm-bridge/internal/codec"
	"github.com/homebrew-fat-ice/hfut-llm-bridge/internal/proxy"
	"github.com/homebrew-fat-ice/hfut-llm-bridge/internal/session"
	"github.com/homebrew-fat-ice/hfut-llm-bridge/internal/webui"
)

func main() {
	var (
		listenAddr   = flag.String("listen", "127.0.0.1:8080", "Local listen address (locked to loopback unless -allow-lan is set)")
		targetURL    = flag.String("target", "http://172.31.243.207/v1", "Intranet OpenAI-compatible base URL")
		webvpnOrigin = flag.String("webvpn", codec.DefaultWebVPNOrigin, "HFUT WebVPN origin URL")
		ticketFlag   = flag.String("ticket", "", "WebVPN ticket cookie value (or set HFUT_WEBVPN_TICKET env)")
		sessionFile  = flag.String("session-file", "", "Custom path to persist WebVPN ticket (0600 permissions)")
		autoLogin    = flag.Bool("login", false, "Launch isolated local Edge/Chrome login window on startup if no valid ticket")
		keepAlive    = flag.Duration("keepalive", 8*time.Minute, "Idle keep-alive heartbeat interval")
		preferIPv4   = flag.Bool("prefer-ipv4", true, "Resolve WebVPN domain to IPv4 first to avoid CERNET2 IPv6 blackholes")
		allowLAN     = flag.Bool("allow-lan", false, "Allow binding to non-loopback addresses (not recommended)")
	)
	flag.Parse()

	if err := enforceLoopbackSafety(*listenAddr, *allowLAN); err != nil {
		log.Fatalf("[security] %v", err)
	}

	mapping, err := codec.BuildTargetMapping(*webvpnOrigin, *targetURL)
	if err != nil {
		log.Fatalf("[config] %v", err)
	}
	if *preferIPv4 {
		mapping.PinWebVPNIPv4()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sessions := session.NewManager(mapping.WebVPNOrigin, *sessionFile, mapping.WebVPNHost)

	initTicket := strings.TrimSpace(*ticketFlag)
	if initTicket == "" {
		initTicket = strings.TrimSpace(os.Getenv("HFUT_WEBVPN_TICKET"))
	}
	if initTicket != "" {
		vCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		if err := sessions.SetAndVerify(vCtx, initTicket); err != nil {
			log.Printf("[session] warning: provided ticket failed verification: %v", err)
		} else {
			log.Printf("[session] ticket verified and active")
		}
		cancel()
	} else if sessions.Snapshot().State == session.StateActive {
		vCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		if err := sessions.VerifyCurrent(vCtx); err != nil {
			log.Printf("[session] cached ticket expired (%v); re-login required", err)
		} else {
			log.Printf("[session] restored active WebVPN session from local cache")
		}
		cancel()
	}

	if *autoLogin && sessions.Snapshot().State != session.StateActive {
		log.Printf("[session] launching local isolated browser window for HFUT WebVPN login...")
		lCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		if err := sessions.LoginViaLocalBrowser(lCtx); err != nil {
			log.Printf("[session] browser login did not complete: %v (you can still login at http://%s)", err, *listenAddr)
		} else {
			log.Printf("[session] browser login succeeded!")
		}
		cancel()
	}

	sessions.StartHeartbeat(ctx, *keepAlive)

	proxyHandler := proxy.NewHandler(mapping, sessions, *listenAddr)
	uiController := webui.NewController(*listenAddr, mapping, sessions, proxyHandler)

	mux := http.NewServeMux()
	uiController.RegisterRoutes(mux)

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	fmt.Printf("============================================================\n")
	fmt.Printf(" HFUT LLM Bridge started (Zero-Dependency Pure Go)\n")
	fmt.Printf(" Local Dashboard : http://%s\n", *listenAddr)
	fmt.Printf(" OpenAI Base URL : http://%s%s\n", *listenAddr, mapping.TargetBasePath)
	fmt.Printf(" Intranet Target : %s%s\n", mapping.TargetOrigin, mapping.TargetBasePath)
	fmt.Printf(" Mapped WebVPN   : %s%s\n", mapping.EncodedPrefix, mapping.TargetBasePath)
	fmt.Printf("============================================================\n")

	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("[server] listen failed: %v", err)
	}
}

func enforceLoopbackSafety(listenAddr string, allowLAN bool) error {
	if allowLAN {
		return nil
	}
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", listenAddr, err)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing to bind non-loopback address %q without explicit -allow-lan flag", listenAddr)
	}
	return nil
}
