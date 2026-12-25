package runtime

import (
	"net"
	"strings"
	"sync"
	"time"
)

// MinWatchdogInterval bounds systemd WATCHDOG=1 heartbeat frequency.
const MinWatchdogInterval = 100 * time.Millisecond

// SDNotify sends one datagram to a systemd NOTIFY_SOCKET path (filesystem or Linux abstract @).
// It returns false silently when sockPath or state is empty, invalid, or unreachable.
func SDNotify(sockPath, state string) bool {
	if sockPath == "" || state == "" {
		return false
	}
	if !strings.HasPrefix(sockPath, "/") && !strings.HasPrefix(sockPath, "@") {
		return false
	}
	addr := sockPath
	if strings.HasPrefix(sockPath, "@") {
		addr = "\x00" + sockPath[1:]
	}
	conn, err := net.Dial("unixgram", addr)
	if err != nil {
		return false
	}
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, writeErr := conn.Write([]byte(state))
	// Read/write datagram socket cleanup; writeErr already captures delivery failure.
	_ = conn.Close()
	return writeErr == nil
}

// WatchdogInterval computes half of WATCHDOG_USEC when enabled for pid.
func WatchdogInterval(env Env, pid int) (time.Duration, bool) {
	rawPID := strings.TrimSpace(EnvGet(env, "WATCHDOG_PID"))
	if rawPID != "" {
		parsedPID, ok := parseStrictASCIIInt(rawPID)
		if !ok || parsedPID != pid {
			return 0, false
		}
	}
	rawUsec := strings.TrimSpace(EnvGet(env, "WATCHDOG_USEC"))
	if rawUsec == "" {
		return 0, false
	}
	usec, ok := parseStrictASCIIInt(rawUsec)
	if !ok || usec <= 0 {
		return 0, false
	}
	// Guard against int64 overflow before multiplying by time.Microsecond.
	const maxSafeUsec = int((1<<63 - 1) / time.Microsecond)
	if usec > maxSafeUsec {
		return (time.Duration(maxSafeUsec) * time.Microsecond) / 2, true
	}
	interval := (time.Duration(usec) * time.Microsecond) / 2
	return max(MinWatchdogInterval, interval), true
}

// Notifier manages idempotent READY=1, WATCHDOG=1, and STOPPING=1 notifications.
type Notifier struct {
	sockPath string
	interval time.Duration
	watchdog bool

	mu       sync.Mutex
	ready    bool
	stopping bool
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewNotifier configures a Notifier from env and the current process ID.
func NewNotifier(env Env, pid int) *Notifier {
	interval, enabled := WatchdogInterval(env, pid)
	return &Notifier{
		sockPath: EnvGet(env, "NOTIFY_SOCKET"),
		interval: interval,
		watchdog: enabled,
		stopCh:   make(chan struct{}),
	}
}

// Send emits a single state datagram to NOTIFY_SOCKET.
func (n *Notifier) Send(state string) bool {
	return SDNotify(n.sockPath, state)
}

// IsReady reports whether Ready has been called.
func (n *Notifier) IsReady() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.ready
}

// Ready emits READY=1 once and starts periodic WATCHDOG=1 pings when configured.
func (n *Notifier) Ready() bool {
	n.mu.Lock()
	if n.ready || n.stopping {
		n.mu.Unlock()
		return false
	}
	n.ready = true
	sock := n.sockPath
	interval := n.interval
	startWatchdog := n.watchdog
	stopCh := n.stopCh
	n.mu.Unlock()

	sent := SDNotify(sock, "READY=1")
	if sent && startWatchdog {
		n.mu.Lock()
		if !n.stopping {
			n.wg.Go(func() {
				ticker := time.NewTicker(interval)
				defer ticker.Stop()
				for {
					select {
					case <-stopCh:
						return
					case <-ticker.C:
						SDNotify(sock, "WATCHDOG=1")
					}
				}
			})
		}
		n.mu.Unlock()
	}
	return sent
}

// Stopping stops the watchdog goroutine, waits for it to exit, and emits STOPPING=1 once.
func (n *Notifier) Stopping() bool {
	n.mu.Lock()
	if n.stopping {
		n.mu.Unlock()
		return false
	}
	n.stopping = true
	close(n.stopCh)
	sock := n.sockPath
	n.mu.Unlock()

	n.wg.Wait()
	return SDNotify(sock, "STOPPING=1")
}
