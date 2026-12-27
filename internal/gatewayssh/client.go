package gatewayssh

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	subprocessWaitDelay = 2 * time.Second
	errMsgCommandFailed = "gateway SSH command failed"
	errMsgSensitiveOut  = "gateway SSH output refused: sensitive material marker detected"
	errMsgOverflowOut   = "gateway SSH output refused: output exceeded maximum size"
)

var errOutputOverflow = errors.New("gateway ssh output overflow")

// Inspector runs fixed read-only diagnostic command groups on the gateway OS.
type Inspector interface {
	Inspect(ctx context.Context, group string) (map[string]any, error)
	Probe(ctx context.Context) error
}

// Runner executes a single hardened SSH invocation with bounded output capture.
type Runner interface {
	Run(ctx context.Context, argv []string) (stdout, stderr string, err error)
}

// Client executes allowlisted diagnostic command groups over hardened OpenSSH.
type Client struct {
	cfg    Config
	runner Runner
	now    func() time.Time
}

// NewClient returns a Client backed by the default bounded OpenSSH exec runner.
func NewClient(cfg Config) *Client {
	return NewClientWithRunner(cfg, execRunner{}, nil)
}

// NewClientWithRunner returns a Client using runner and now (defaulting to execRunner and UTC now).
func NewClientWithRunner(cfg Config, runner Runner, now func() time.Time) *Client {
	if runner == nil {
		runner = execRunner{}
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if cfg.SSHBinary == "" {
		cfg.SSHBinary = DefaultSSHBinary
	}
	if cfg.User == "" {
		cfg.User = DefaultUser
	}
	if cfg.Port == 0 {
		cfg.Port = DefaultPort
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeoutSeconds * time.Second
	}
	return &Client{
		cfg:    cfg,
		runner: runner,
		now:    now,
	}
}

// Inspect executes one compile-time fixed command group and returns a unifi-gateway-os.v1 envelope.
func (c *Client) Inspect(ctx context.Context, group string) (map[string]any, error) {
	cmds, ok := lookupCommands(group)
	if !ok {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "unknown gateway SSH command group")
	}

	callCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()

	outputs := make([]string, 0, len(cmds))
	for _, command := range cmds {
		argv := buildSSHArgv(c.cfg, command)
		stdout, stderr, err := c.runner.Run(callCtx, argv)
		if err != nil {
			if errors.Is(err, errOutputOverflow) {
				return nil, unifi.NewError(unifi.CodeResponseInvalid, errMsgOverflowOut)
			}
			return nil, unifi.NewError(unifi.CodeUpstreamUnavailable, errMsgCommandFailed)
		}
		if len(stdout)+len(stderr) > OutputRefusalBytes {
			return nil, unifi.NewError(unifi.CodeResponseInvalid, errMsgOverflowOut)
		}
		if hasSensitiveMarker(stdout) || hasSensitiveMarker(stderr) {
			return nil, unifi.NewError(unifi.CodeResponseInvalid, errMsgSensitiveOut)
		}
		if trimmed := strings.TrimRight(stdout, "\n"); trimmed != "" {
			outputs = append(outputs, trimmed)
		}
	}

	joined := strings.Join(outputs, "\n")
	if hasSensitiveMarker(joined) {
		return nil, unifi.NewError(unifi.CodeResponseInvalid, errMsgSensitiveOut)
	}
	output, truncated := truncateUTF8(joined, MaxOutputBytes)
	return map[string]any{
		"schema":        GatewayOSSchema,
		"observed_at":   c.now().UTC().Format(time.RFC3339),
		"command_group": group,
		"output":        output,
		"truncated":     truncated,
	}, nil
}

// Probe runs the fixed uptime command group to verify connectivity and pinned host keys.
func (c *Client) Probe(ctx context.Context) error {
	_, err := c.Inspect(ctx, "uptime")
	return err
}

func buildSSHArgv(cfg Config, command string) []string {
	sshBinary := cfg.SSHBinary
	if sshBinary == "" {
		sshBinary = DefaultSSHBinary
	}
	user := cfg.User
	if user == "" {
		user = DefaultUser
	}
	port := cfg.Port
	if port == 0 {
		port = DefaultPort
	}
	return []string{
		sshBinary,
		"-F", "/dev/null",
		"-T",
		"-i", cfg.KeyFile,
		"-p", strconv.Itoa(port),
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=5",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "UserKnownHostsFile=" + cfg.KnownHostsFile,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "CheckHostIP=no",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "ForwardAgent=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "PermitLocalCommand=no",
		"--",
		user + "@" + cfg.Host,
		command,
	}
}

func hasSensitiveMarker(s string) bool {
	if strings.Contains(s, "PRIVATE KEY") {
		return true
	}
	lower := strings.ToLower(s)
	return strings.Contains(lower, "privatekey") ||
		strings.Contains(lower, "presharedkey") ||
		strings.Contains(lower, "x-api-key")
}

func truncateUTF8(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, argv []string) (string, string, error) {
	if len(argv) == 0 {
		return "", "", errors.New("empty ssh argv")
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = subprocessWaitDelay

	budget := &outputBudget{
		limit:  OutputRefusalBytes,
		cancel: cancel,
	}
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &cappedWriter{budget: budget, dst: &stdoutBuf}
	cmd.Stderr = &cappedWriter{budget: budget, dst: &stderrBuf}

	runErr := cmd.Run()
	stdout, stderr, overflow := budget.snapshot(&stdoutBuf, &stderrBuf)
	if overflow {
		return "", "", errOutputOverflow
	}
	if runErr != nil {
		return "", "", runErr
	}
	return stdout, stderr, nil
}

type outputBudget struct {
	mu       sync.Mutex
	limit    int
	used     int
	overflow bool
	cancel   context.CancelFunc
}

func (b *outputBudget) write(dst *bytes.Buffer, p []byte) (int, error) {
	b.mu.Lock()
	if b.overflow {
		b.mu.Unlock()
		return len(p), nil
	}
	remaining := b.limit - b.used
	if len(p) > remaining {
		b.overflow = true
		cancel := b.cancel
		b.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		return len(p), nil
	}
	b.used += len(p)
	_, _ = dst.Write(p)
	b.mu.Unlock()
	return len(p), nil
}

func (b *outputBudget) snapshot(stdoutBuf, stderrBuf *bytes.Buffer) (string, string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return stdoutBuf.String(), stderrBuf.String(), b.overflow
}

type cappedWriter struct {
	budget *outputBudget
	dst    *bytes.Buffer
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	return w.budget.write(w.dst, p)
}
