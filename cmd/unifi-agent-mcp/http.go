package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	healthPath        = "/health"
	mcpPath           = "/mcp"
	ssePath           = "/sse"
	healthBody        = `{"status":"ok","service":"unifi-agent-mcp"}`
	maxRequestBytes   = 4 << 20
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 30 * time.Second
	idleTimeout       = 2 * time.Minute
	minWriteTimeout   = 120 * time.Second
	shutdownTimeout   = 30 * time.Second
)

type tokenRoleKey struct{}

type tokenRole int

const (
	roleNone tokenRole = iota
	roleRead
	roleRequest
)

func normalizeHost(raw string) string {
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		if ip, err := netip.ParseAddr(raw[1 : len(raw)-1]); err == nil && ip.Is6() {
			return ip.String()
		}
	}
	return raw
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		ip, err := netip.ParseAddr(host[1 : len(host)-1])
		return err == nil && ip.Is6() && ip.IsLoopback()
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func isLoopbackHostPort(hostport string) bool {
	if hostport == "" {
		return false
	}
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return isLoopbackHost(host)
}

func listen(ctx context.Context, address string) (net.Listener, error) {
	network := "tcp"
	if host, _, err := net.SplitHostPort(address); err == nil {
		if ip, perr := netip.ParseAddr(host); perr == nil && ip.Is4() {
			network = "tcp4"
		}
	}
	var lc net.ListenConfig
	return lc.Listen(ctx, network, address)
}

func writeTimeout(controllerTimeout time.Duration) time.Duration {
	return max(minWriteTimeout, 3*controllerTimeout+30*time.Second)
}

func serverWriteTimeout(transport string, controllerTimeout time.Duration) time.Duration {
	if transport == "sse" {
		// Long-lived SSE GET streams must not expire under http.Server.WriteTimeout;
		// non-streaming /health and POST requests apply per-response deadlines instead.
		return 0
	}
	return writeTimeout(controllerTimeout)
}

func onlyLocalHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if localAddr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && localAddr != nil {
			if isLoopbackHostPort(localAddr.String()) && !isLoopbackHostPort(r.Host) {
				http.Error(w, "Forbidden: invalid Host header", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func withDualBearerTokens(readHash, requestHash [sha256.Size]byte, next http.Handler) http.Handler {
	unauthorized := func(w http.ResponseWriter) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "a valid bearer token is required", http.StatusUnauthorized)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		given := strings.TrimSpace(token)
		if !ok || !strings.EqualFold(scheme, "Bearer") || given == "" {
			unauthorized(w)
			return
		}
		sum := sha256.Sum256([]byte(given))
		// Always evaluate both digests without short-circuiting.
		isRead := subtle.ConstantTimeCompare(sum[:], readHash[:])
		isReq := subtle.ConstantTimeCompare(sum[:], requestHash[:])
		if isRead == 1 && isReq == 1 {
			unauthorized(w)
			return
		}
		var role tokenRole
		switch {
		case isReq == 1:
			role = roleRequest
		case isRead == 1:
			role = roleRead
		default:
			unauthorized(w)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tokenRoleKey{}, role)))
	})
}

func buildHTTPHandler(cfg loadedConfig, readServer, fullServer *mcp.Server, streamCtx context.Context) http.Handler {
	var healthHandler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(readTimeout))
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, healthBody)
		}
	})
	if cfg.requireLoopback {
		healthHandler = onlyLocalHost(healthHandler)
	}

	getServer := func(r *http.Request) *mcp.Server {
		if cfg.mode != modeApprovalBearer {
			return fullServer
		}
		role, _ := r.Context().Value(tokenRoleKey{}).(tokenRole)
		switch role {
		case roleRead:
			return readServer
		case roleRequest:
			return fullServer
		default:
			return nil
		}
	}

	var mcpHandler http.Handler
	if cfg.transport == "sse" {
		sseOpts := &mcp.SSEOptions{MaxRequestBodyBytes: maxRequestBytes}
		var sseTarget http.Handler
		if cfg.mode == modeApprovalBearer {
			// Separate handlers keep read-role and request-role session IDs strictly disjoint.
			readSSE := mcp.NewSSEHandler(func(*http.Request) *mcp.Server { return readServer }, sseOpts)
			fullSSE := mcp.NewSSEHandler(func(*http.Request) *mcp.Server { return fullServer }, sseOpts)
			sseTarget = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				role, _ := r.Context().Value(tokenRoleKey{}).(tokenRole)
				switch role {
				case roleRead:
					readSSE.ServeHTTP(w, r)
				case roleRequest:
					fullSSE.ServeHTTP(w, r)
				default:
					http.Error(w, "a valid bearer token is required", http.StatusUnauthorized)
				}
			})
		} else {
			sseTarget = mcp.NewSSEHandler(getServer, sseOpts)
		}
		mcpHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && streamCtx != nil {
				reqCtx, cancel := context.WithCancel(r.Context())
				stop := context.AfterFunc(streamCtx, cancel)
				defer stop()
				defer cancel()
				r = r.WithContext(reqCtx)
			} else if r.Method != http.MethodGet {
				_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(readTimeout))
			}
			sseTarget.ServeHTTP(w, r)
		})
	} else {
		mcpHandler = mcp.NewStreamableHTTPHandler(getServer, &mcp.StreamableHTTPOptions{
			Stateless:           true,
			MaxRequestBodyBytes: maxRequestBytes,
		})
	}
	if cfg.requireLoopback {
		mcpHandler = onlyLocalHost(mcpHandler)
	}

	mux := http.NewServeMux()
	if cfg.transport == "sse" {
		mux.Handle(ssePath, mcpHandler)
	} else {
		mux.Handle(mcpPath, mcpHandler)
	}

	var protected http.Handler = mux
	if cfg.mode == modeApprovalBearer {
		protected = withDualBearerTokens(cfg.readTokenHash, cfg.requestTokenHash, mux)
	}

	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Match exact /health before ServeMux so unclean paths never redirect prior to auth.
		if r.URL.Path == healthPath {
			healthHandler.ServeHTTP(w, r)
			return
		}
		protected.ServeHTTP(w, r)
	})
	return http.NewCrossOriginProtection().Handler(root)
}

func newHTTPServer(cfg loadedConfig, handler http.Handler, stderr io.Writer) *http.Server {
	logOut := stderr
	if logOut == nil {
		logOut = io.Discard
	}
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      serverWriteTimeout(cfg.transport, cfg.timeout),
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(slog.NewJSONHandler(logOut, nil), slog.LevelError),
	}
}

func serveHTTP(ctx context.Context, cfg loadedConfig, listener net.Listener, readServer, fullServer *mcp.Server, stderr io.Writer, notify func(string) bool) error {
	streamCtx, cancelStreams := context.WithCancel(context.Background())
	defer cancelStreams()
	handler := buildHTTPHandler(cfg, readServer, fullServer, streamCtx)
	return serveHTTPHandler(ctx, cfg, listener, handler, cancelStreams, stderr, notify)
}

func serveHTTPHandler(ctx context.Context, cfg loadedConfig, listener net.Listener, handler http.Handler, cancelStreams context.CancelFunc, stderr io.Writer, notify func(string) bool) error {
	if cfg.mode == modeApprovalBearer || !cfg.allowUnauth {
		addr, ok := listener.Addr().(*net.TCPAddr)
		if !ok || !addr.IP.IsLoopback() {
			_ = listener.Close()
			return runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_MCP_HOST", "resolved listener address is not loopback")
		}
	}

	serving := newHTTPServer(cfg, handler, stderr)

	served := make(chan error, 1)
	go func() {
		served <- serving.Serve(listener)
	}()

	if notify != nil {
		notify("READY=1")
	}

	select {
	case err := <-served:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		if notify != nil {
			notify("STOPPING=1")
		}
		if cancelStreams != nil {
			cancelStreams()
		}
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		shutdownErr := serving.Shutdown(shutdownCtx)
		serveErr := <-served
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			return serveErr
		}
		return shutdownErr
	}
}
