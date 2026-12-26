// Package unifi implements the pooled, TLS-pinned UniFi Network Integration API client
// and shared stable error codes.
package unifi

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
)

// Stable error codes across controller, broker, policy, executor, and MCP boundaries.
const (
	CodeAPINotConfigured      = "UNIFI_API_NOT_CONFIGURED"
	CodeAPIUnsupported        = "UNIFI_API_UNSUPPORTED"
	CodeAuthFailed            = "UNIFI_AUTH_FAILED"
	CodeBatchPartialUncertain = "UNIFI_BATCH_PARTIAL_UNCERTAIN"
	CodeBrokerConfig          = "UNIFI_BROKER_CONFIG"
	CodeBrokerInvalid         = "UNIFI_BROKER_INVALID"
	CodeBrokerRateLimited     = "UNIFI_BROKER_RATE_LIMITED"
	CodeBrokerRefused         = "UNIFI_BROKER_REFUSED"
	CodeBrokerUnavailable     = "UNIFI_BROKER_UNAVAILABLE"
	CodeBrokerUnsupported     = "UNIFI_BROKER_UNSUPPORTED"
	CodeExecutorConfig        = "UNIFI_EXECUTOR_CONFIG"
	CodeGrantExpired          = "UNIFI_GRANT_EXPIRED"
	CodeGrantRefused          = "UNIFI_GRANT_REFUSED"
	CodeInputInvalid          = "UNIFI_INPUT_INVALID"
	CodeMCPConfig             = "UNIFI_MCP_CONFIG"
	CodePolicyChanged         = "UNIFI_POLICY_CHANGED"
	CodeRateLimited           = "UNIFI_RATE_LIMITED"
	CodeReadbackUnverified    = "UNIFI_READBACK_UNVERIFIED"
	CodeResponseInvalid       = "UNIFI_RESPONSE_INVALID"
	CodeRuleUnsupported       = "UNIFI_RULE_UNSUPPORTED"
	CodeScanIncomplete        = "UNIFI_SCAN_INCOMPLETE"
	CodeTargetRefused         = "UNIFI_TARGET_REFUSED"
	CodeTLSFailed             = "UNIFI_TLS_FAILED"
	CodeTrafficListReferenced = "UNIFI_TRAFFIC_LIST_REFERENCED"
	CodeUpstreamUnavailable   = "UNIFI_UPSTREAM_UNAVAILABLE"
	CodeVerified              = "UNIFI_VERIFIED"
)

// APIError is a stable client-visible failure at an upstream or policy boundary.
// Setting, when non-empty, names the offending configuration setting without echoing its value.
type APIError struct {
	Code       string
	Setting    string
	Detail     string
	HTTPStatus int
}

// NewError creates an APIError without a setting name.
func NewError(code, detail string) *APIError {
	return &APIError{Code: code, Detail: detail}
}

// NewSettingError creates an APIError formatted as "CODE: SETTING: detail".
func NewSettingError(code, setting, detail string) *APIError {
	return &APIError{Code: code, Setting: setting, Detail: detail}
}

func (e *APIError) Error() string {
	if e.Setting != "" {
		return fmt.Sprintf("%s: %s: %s", e.Code, e.Setting, e.Detail)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Detail)
}

// WorkerPanicError reports a recovered panic from a concurrent worker goroutine.
type WorkerPanicError struct {
	Cause any
	Stack []byte
}

func (e *WorkerPanicError) Error() string {
	return fmt.Sprintf("%s: internal tool error", CodeUpstreamUnavailable)
}

func (e *WorkerPanicError) Unwrap() error {
	return NewError(CodeUpstreamUnavailable, "internal tool error")
}

// CodeOf returns the stable UNIFI_* code if err wraps an *APIError, or "".
func CodeOf(err error) string {
	if apiErr, ok := errors.AsType[*APIError](err); ok {
		return apiErr.Code
	}
	return ""
}

type writeTrackerKey struct{}

// WriteTracker records whether a write tool call has started dispatching a mutation.
type WriteTracker struct {
	attempted atomic.Bool
}

// WithWriteTracker attaches a fresh WriteTracker to ctx and returns both.
func WithWriteTracker(ctx context.Context) (context.Context, *WriteTracker) {
	tracker := &WriteTracker{}
	return context.WithValue(ctx, writeTrackerKey{}, tracker), tracker
}

// MarkWriteAttempted records that a mutation request is about to be dispatched.
func MarkWriteAttempted(ctx context.Context) {
	if ctx == nil {
		return
	}
	if tracker, ok := ctx.Value(writeTrackerKey{}).(*WriteTracker); ok && tracker != nil {
		tracker.attempted.Store(true)
	}
}

// Attempted reports whether MarkWriteAttempted was called for this tool invocation.
func (t *WriteTracker) Attempted() bool {
	return t != nil && t.attempted.Load()
}
