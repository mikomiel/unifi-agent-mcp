package broker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	// Prefix is the privilege-broker UniFi request API path prefix.
	Prefix = "/v1/unifi/requests"
	// MaxResponseBytes caps broker JSON responses at 64 KiB.
	MaxResponseBytes = 65536
	// MaxProposalBytes caps canonical JSON proposals submitted to the broker at 32 KiB.
	MaxProposalBytes = 32768
	// ExecutorCapabilities advertises all operations supported by this Go executor.
	ExecutorCapabilities = "policy,reorder,traffic_list,policy_batch"
	// CapabilitiesHeader names the single header sent on executor queue/claim/recovery calls.
	CapabilitiesHeader = "X-UniFi-Executor-Capabilities"
	// ComponentVersionHeader names the optional caller version header sent on broker calls.
	ComponentVersionHeader = "Component-Version"
	// MaxQueueIDs bounds each queue ID slice returned by GET /v1/unifi/work.
	MaxQueueIDs = 20
	// MaxListLimit bounds GET /v1/unifi/requests page sizes.
	MaxListLimit = 100
	// DefaultListLimit is used when ListRequests receives limit == 0.
	DefaultListLimit = 20
	// DefaultTimeout is the default broker HTTP timeout.
	DefaultTimeout = 10 * time.Second

	maxComponentVersionLen = 64
)

var allowedListStatuses = map[string]struct{}{
	"":         {},
	"pending":  {},
	"approved": {},
	"denied":   {},
	"expired":  {},
}

// Config holds validated mTLS settings for connecting to privilege-broker.
type Config struct {
	BaseURL          string
	ClientCert       tls.Certificate
	RootCAs          *x509.CertPool
	Timeout          time.Duration
	MaxResponseBytes int
	// ComponentVersion is an optional token sent in the Component-Version header.
	ComponentVersion string
}

// SubmitResult carries the non-secret reference returned by POST /v1/unifi/requests.
type SubmitResult struct {
	RequestID   string `json:"request_id"`
	Status      string `json:"status"`
	ApprovalURL string `json:"approval_url"`
}

// BatchCreatedID pairs a verified create step index and optional client_ref with its controller UUID.
type BatchCreatedID struct {
	StepIndex int     `json:"step_index"`
	ClientRef *string `json:"client_ref"`
	PolicyID  string  `json:"policy_id"`
}

// BatchStepResult records the bounded per-step execution or reconciliation status.
type BatchStepResult struct {
	Index     int     `json:"index"`
	Op        string  `json:"op"`
	ClientRef *string `json:"client_ref,omitempty"`
	PolicyID  *string `json:"policy_id"`
	Status    string  `json:"status"`
}

// BatchResult holds bounded execution or reconciliation results for a policy_batch request.
// Nil slices are omitted via omitzero for compact GET /v1/unifi/requests summaries;
// non-nil empty slices are serialized as [] for full POST /result and GET /requests/{id} payloads.
type BatchResult struct {
	CreatedPolicyIDs []BatchCreatedID  `json:"created_policy_ids,omitzero"`
	UpdatedPolicyIDs []string          `json:"updated_policy_ids,omitzero"`
	DeletedPolicyIDs []string          `json:"deleted_policy_ids,omitzero"`
	ReorderStatus    string            `json:"reorder_status"`
	StepsTotal       int               `json:"steps_total"`
	StepsAttempted   int               `json:"steps_attempted"`
	StepsVerified    int               `json:"steps_verified"`
	FailedStepIndex  *int              `json:"failed_step_index"`
	Steps            []BatchStepResult `json:"steps,omitzero"`
}

// RequestResult allowlists execution outcome fields reported by privilege-broker.
// Batch is mutually exclusive with ObservedPolicyID and ObservedListID.
type RequestResult struct {
	State            *string      `json:"state"`
	Code             *string      `json:"code"`
	ObservedPolicyID *string      `json:"observed_policy_id"`
	ObservedListID   *string      `json:"observed_list_id"`
	Batch            *BatchResult `json:"batch,omitempty"`
	omitObservedIDs  bool
}

// MarshalJSON preserves single-op JSON unchanged and omits observed_*_id fields for batch results
// (including batch-less refused policy_batch responses from privilege-broker).
func (r RequestResult) MarshalJSON() ([]byte, error) {
	if r.Batch != nil {
		return json.Marshal(struct {
			State *string      `json:"state"`
			Code  *string      `json:"code"`
			Batch *BatchResult `json:"batch"`
		}{
			State: r.State,
			Code:  r.Code,
			Batch: r.Batch,
		}, json.Deterministic(true))
	}
	if r.omitObservedIDs {
		return json.Marshal(struct {
			State *string `json:"state"`
			Code  *string `json:"code"`
		}{
			State: r.State,
			Code:  r.Code,
		}, json.Deterministic(true))
	}
	return json.Marshal(struct {
		State            *string `json:"state"`
		Code             *string `json:"code"`
		ObservedPolicyID *string `json:"observed_policy_id"`
		ObservedListID   *string `json:"observed_list_id"`
	}{
		State:            r.State,
		Code:             r.Code,
		ObservedPolicyID: r.ObservedPolicyID,
		ObservedListID:   r.ObservedListID,
	}, json.Deterministic(true))
}

// RequestStatus holds the allowlisted fields of GET /v1/unifi/requests/{id}.
type RequestStatus struct {
	RequestID      string         `json:"request_id"`
	Status         *string        `json:"status"`
	ExecutionState *string        `json:"execution_state"`
	Result         *RequestResult `json:"result"`
}

// RequestSummary holds the non-secret summary fields returned by GET /v1/unifi/requests.
type RequestSummary struct {
	RequestID      string         `json:"request_id"`
	Operation      *string        `json:"operation"`
	Status         *string        `json:"status"`
	ExecutionState *string        `json:"execution_state"`
	CreatedAt      any            `json:"created_at"`
	ExpiresAt      any            `json:"expires_at"`
	PickupDeadline any            `json:"pickup_deadline,omitempty"`
	Result         *RequestResult `json:"result,omitempty"`
}

// ConfigFromEnv reads and validates broker mTLS settings from env.
// Errors name only the offending setting and a fixed short reason without echoing values or paths.
func ConfigFromEnv(env runtime.Env) (Config, error) {
	rawURL, err := runtime.ReadNonEmpty(env, "UNIFI_BROKER_URL", unifi.CodeBrokerConfig)
	if err != nil {
		return Config{}, err
	}
	baseURL, err := validateBrokerURL(rawURL)
	if err != nil {
		return Config{}, err
	}
	certPath, err := runtime.ReadNonEmpty(env, "UNIFI_BROKER_CLIENT_CERT_FILE", unifi.CodeBrokerConfig)
	if err != nil {
		return Config{}, err
	}
	keyPath, err := runtime.ReadNonEmpty(env, "UNIFI_BROKER_CLIENT_KEY_FILE", unifi.CodeBrokerConfig)
	if err != nil {
		return Config{}, err
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return Config{}, runtime.NewConfigError(unifi.CodeBrokerConfig, "UNIFI_BROKER_CLIENT_CERT_FILE", "file is unreadable")
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return Config{}, runtime.NewConfigError(unifi.CodeBrokerConfig, "UNIFI_BROKER_CLIENT_KEY_FILE", "file is unreadable")
	}
	clientCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return Config{}, runtime.NewConfigError(unifi.CodeBrokerConfig, "UNIFI_BROKER_CLIENT_CERT_FILE", "client certificate or key is invalid")
	}
	var rootCAs *x509.CertPool
	caPath := strings.TrimSpace(runtime.EnvGet(env, "UNIFI_BROKER_CA_FILE"))
	if caPath != "" {
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return Config{}, runtime.NewConfigError(unifi.CodeBrokerConfig, "UNIFI_BROKER_CA_FILE", "file is unreadable")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return Config{}, runtime.NewConfigError(unifi.CodeBrokerConfig, "UNIFI_BROKER_CA_FILE", "file contains no valid CA certificates")
		}
		rootCAs = pool
	}
	return Config{
		BaseURL:          baseURL,
		ClientCert:       clientCert,
		RootCAs:          rootCAs,
		Timeout:          DefaultTimeout,
		MaxResponseBytes: MaxResponseBytes,
	}, nil
}

func validateBrokerURL(rawURL string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", runtime.NewConfigError(unifi.CodeBrokerConfig, "UNIFI_BROKER_URL", "not set")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" ||
		parsed.User != nil || (parsed.Path != "" && parsed.Path != "/") ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", runtime.NewConfigError(unifi.CodeBrokerConfig, "UNIFI_BROKER_URL", "must be an HTTPS origin without path, query, fragment, or credentials")
	}
	if portText := parsed.Port(); portText != "" {
		port, perr := strconv.Atoi(portText)
		if perr != nil || port < 1 || port > 65535 {
			return "", runtime.NewConfigError(unifi.CodeBrokerConfig, "UNIFI_BROKER_URL", "must specify a valid port from 1 to 65535")
		}
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func validateComponentVersion(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > maxComponentVersionLen {
		return "", runtime.NewConfigError(unifi.CodeBrokerConfig, "ComponentVersion", "must be a valid component version token")
	}
	for i := range len(raw) {
		if !isComponentVersionByte(raw[i]) {
			return "", runtime.NewConfigError(unifi.CodeBrokerConfig, "ComponentVersion", "must be a valid component version token")
		}
	}
	return raw, nil
}

func isComponentVersionByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '.' || b == '_' || b == '+' || b == '/' || b == '!' || b == '-'
}

// Client is a pooled mTLS HTTPS client for privilege-broker's UniFi routes.
type Client struct {
	cfg        Config
	transport  *http.Transport
	httpClient *http.Client
}

// NewClient constructs a Client backed by one persistent mTLS http.Transport.
// Proxies and redirects are always disabled.
func NewClient(cfg Config) (*Client, error) {
	baseURL, err := validateBrokerURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	cfg.BaseURL = baseURL
	componentVersion, err := validateComponentVersion(cfg.ComponentVersion)
	if err != nil {
		return nil, err
	}
	cfg.ComponentVersion = componentVersion
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = MaxResponseBytes
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    cfg.RootCAs,
	}
	if len(cfg.ClientCert.Certificate) > 0 {
		tlsCfg.Certificates = []tls.Certificate{cfg.ClientCert}
	}
	transport := &http.Transport{
		Proxy:               nil,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: cfg.Timeout,
		TLSClientConfig:     tlsCfg,
	}
	httpClient := &http.Client{
		Transport: transport,
		Timeout:   cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Client{
		cfg:        cfg,
		transport:  transport,
		httpClient: httpClient,
	}, nil
}

// CloseIdleConnections releases idle keep-alive connections held by the shared transport.
func (c *Client) CloseIdleConnections() {
	c.transport.CloseIdleConnections()
}

func (c *Client) call(ctx context.Context, method, path string, query url.Values, body any, executor bool) (map[string]any, error) {
	fullURL := c.cfg.BaseURL + path
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}
	var bodyReader io.Reader
	if body != nil {
		encoded, err := policy.CanonicalJSON(body)
		if err != nil {
			return nil, unifi.NewError(unifi.CodeInputInvalid, "broker request body could not be encoded as JSON")
		}
		bodyReader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeBrokerConfig, "broker request URL is invalid")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.ComponentVersion != "" {
		req.Header.Set(ComponentVersionHeader, c.cfg.ComponentVersion)
	}
	if executor {
		req.Header.Set(CapabilitiesHeader, ExecutorCapabilities)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeBrokerUnavailable, "broker request failed")
	}
	// Read-only response body; close errors do not affect the parsed result.
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, &unifi.APIError{
			Code:       unifi.CodeBrokerUnavailable,
			Detail:     "broker redirect refused",
			HTTPStatus: resp.StatusCode,
		}
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		// Never read or echo rate-limit response bodies.
		return nil, &unifi.APIError{
			Code:       unifi.CodeBrokerRateLimited,
			Detail:     "broker rate limit reached",
			HTTPStatus: http.StatusTooManyRequests,
		}
	}
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden,
		http.StatusNotFound, http.StatusConflict, http.StatusRequestEntityTooLarge,
		http.StatusUnprocessableEntity:
		return nil, &unifi.APIError{
			Code:       unifi.CodeBrokerRefused,
			Detail:     fmt.Sprintf("broker returned HTTP %d", resp.StatusCode),
			HTTPStatus: resp.StatusCode,
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &unifi.APIError{
			Code:       unifi.CodeBrokerUnavailable,
			Detail:     fmt.Sprintf("broker returned HTTP %d", resp.StatusCode),
			HTTPStatus: resp.StatusCode,
		}
	}

	payload, err := io.ReadAll(io.LimitReader(resp.Body, int64(c.cfg.MaxResponseBytes)+1))
	if err != nil {
		return nil, unifi.NewError(unifi.CodeBrokerUnavailable, "broker response read failed")
	}
	if len(payload) > c.cfg.MaxResponseBytes {
		return nil, unifi.NewError(unifi.CodeBrokerInvalid, "broker response exceeded its size limit")
	}
	// Preserve exact JSON integers as int64 so signed grants and proposals verify byte-for-byte.
	decoded, err := policy.DecodeStrictObject(payload)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeBrokerInvalid, "broker did not return valid JSON object")
	}
	return decoded, nil
}

// Submit queues a proposal with privilege-broker after enforcing the 32 KiB canonical JSON cap.
func (c *Client) Submit(ctx context.Context, proposal map[string]any) (SubmitResult, error) {
	if proposal == nil {
		return SubmitResult{}, unifi.NewError(unifi.CodeInputInvalid, "proposal must be an object")
	}
	canonical, err := policy.CanonicalJSON(proposal)
	if err != nil {
		return SubmitResult{}, unifi.NewError(unifi.CodeInputInvalid, "proposal cannot be encoded as canonical JSON")
	}
	if len(canonical) > MaxProposalBytes {
		return SubmitResult{}, unifi.NewError(unifi.CodeInputInvalid, "the proposal exceeds the broker's 32 KiB limit")
	}
	unifi.MarkWriteAttempted(ctx)
	resp, err := c.call(ctx, http.MethodPost, Prefix, nil, proposal, false)
	if err != nil {
		if apiErr, ok := errors.AsType[*unifi.APIError](err); ok {
			if apiErr.HTTPStatus == http.StatusMethodNotAllowed {
				return SubmitResult{}, &unifi.APIError{
					Code:       unifi.CodeBrokerUnsupported,
					Detail:     "broker does not support this operation",
					HTTPStatus: apiErr.HTTPStatus,
				}
			}
			if apiErr.Code == unifi.CodeBrokerUnavailable || apiErr.Code == unifi.CodeBrokerInvalid {
				detail := "broker approval request outcome is unknown after POST; check pending requests before retrying and do not retry blindly"
				if apiErr.HTTPStatus > 0 {
					detail = fmt.Sprintf("broker returned HTTP %d; approval request outcome is unknown after POST; check pending requests before retrying and do not retry blindly", apiErr.HTTPStatus)
				}
				return SubmitResult{}, &unifi.APIError{
					Code:       apiErr.Code,
					Detail:     detail,
					HTTPStatus: apiErr.HTTPStatus,
				}
			}
		}
		return SubmitResult{}, err
	}
	rawID, okID := resp["request_id"].(string)
	rawApproval, okApp := resp["approval_url"].(string)
	if !okID || !okApp {
		return SubmitResult{}, unifi.NewError(
			unifi.CodeBrokerInvalid,
			"broker returned an invalid request reference; approval request outcome is unknown — check pending requests before retrying and do not retry blindly",
		)
	}
	reqID, err := policy.ParseUUID(rawID)
	if err != nil {
		return SubmitResult{}, unifi.NewError(
			unifi.CodeBrokerInvalid,
			"broker returned an invalid request reference; approval request outcome is unknown — check pending requests before retrying and do not retry blindly",
		)
	}
	approval, err := url.Parse(rawApproval)
	if err != nil || resp["status"] != "pending" ||
		approval.Scheme != "https" || approval.Hostname() == "" || approval.User != nil ||
		approval.Path != Prefix+"/"+reqID+"/approval" ||
		approval.RawQuery != "" || approval.ForceQuery || approval.Fragment != "" {
		return SubmitResult{}, unifi.NewError(
			unifi.CodeBrokerInvalid,
			"broker returned an invalid approval reference; approval request outcome is unknown — check pending requests before retrying and do not retry blindly",
		)
	}
	return SubmitResult{
		RequestID:   reqID,
		Status:      "pending",
		ApprovalURL: approval.String(),
	}, nil
}

// Status reads the status and optional allowlisted result of one broker request.
func (c *Client) Status(ctx context.Context, requestID string) (RequestStatus, error) {
	normID, err := policy.ParseUUID(requestID)
	if err != nil {
		return RequestStatus{}, unifi.NewError(unifi.CodeInputInvalid, "request_id must be a UUID")
	}
	resp, err := c.call(ctx, http.MethodGet, Prefix+"/"+normID, nil, nil, false)
	if err != nil {
		return RequestStatus{}, err
	}
	if gotID, ok := resp["request_id"].(string); !ok || gotID != normID {
		return RequestStatus{}, unifi.NewError(unifi.CodeBrokerInvalid, "broker returned a different request")
	}
	res, err := parseRequestResult(resp["result"], false)
	if err != nil {
		return RequestStatus{}, err
	}
	return RequestStatus{
		RequestID:      normID,
		Status:         optionalString(resp["status"]),
		ExecutionState: optionalString(resp["execution_state"]),
		Result:         res,
	}, nil
}

// ListRequests retrieves bounded non-secret summaries from GET /v1/unifi/requests.
// Older brokers returning HTTP 404 or 405 fail closed with UNIFI_BROKER_UNSUPPORTED.
func (c *Client) ListRequests(ctx context.Context, status string, limit int) ([]RequestSummary, error) {
	if _, ok := allowedListStatuses[status]; !ok {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "unsupported request status filter")
	}
	if limit == 0 {
		limit = DefaultListLimit
	}
	if limit < 0 || limit > MaxListLimit {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "limit must be between 1 and 100")
	}
	query := url.Values{"limit": {strconv.Itoa(limit)}}
	if status != "" {
		query.Set("status", status)
	}
	resp, err := c.call(ctx, http.MethodGet, Prefix, query, nil, false)
	if err != nil {
		if apiErr, ok := errors.AsType[*unifi.APIError](err); ok &&
			(apiErr.HTTPStatus == http.StatusNotFound || apiErr.HTTPStatus == http.StatusMethodNotAllowed) {
			return nil, &unifi.APIError{
				Code:       unifi.CodeBrokerUnsupported,
				Detail:     "broker does not support listing requests",
				HTTPStatus: apiErr.HTTPStatus,
			}
		}
		return nil, err
	}
	rawList, ok := resp["requests"].([]any)
	if !ok || rawList == nil || len(rawList) > MaxListLimit {
		return nil, unifi.NewError(unifi.CodeBrokerInvalid, "broker returned an invalid request list")
	}
	out := make([]RequestSummary, 0, len(rawList))
	for _, member := range rawList {
		obj, ok := member.(map[string]any)
		if !ok || obj == nil {
			return nil, unifi.NewError(unifi.CodeBrokerInvalid, "broker returned an invalid request summary")
		}
		rawID, ok := obj["request_id"].(string)
		if !ok {
			return nil, unifi.NewError(unifi.CodeBrokerInvalid, "broker returned an invalid request summary")
		}
		reqID, err := policy.ParseUUID(rawID)
		if err != nil {
			return nil, unifi.NewError(unifi.CodeBrokerInvalid, "broker returned an invalid request summary")
		}
		res, err := parseRequestResult(obj["result"], true)
		if err != nil {
			return nil, err
		}
		out = append(out, RequestSummary{
			RequestID:      reqID,
			Operation:      optionalString(obj["operation"]),
			Status:         optionalString(obj["status"]),
			ExecutionState: optionalString(obj["execution_state"]),
			CreatedAt:      allowScalarTime(obj["created_at"]),
			ExpiresAt:      allowScalarTime(obj["expires_at"]),
			PickupDeadline: allowScalarTime(obj["pickup_deadline"]),
			Result:         res,
		})
	}
	return out, nil
}

// Work reads the bounded approved and recovery queues using the executor capabilities header.
func (c *Client) Work(ctx context.Context) (ready, recover []string, err error) {
	resp, err := c.call(ctx, http.MethodGet, "/v1/unifi/work", nil, nil, true)
	if err != nil {
		return nil, nil, err
	}
	ready, err = parseQueueIDs(resp["request_ids"])
	if err != nil {
		return nil, nil, err
	}
	recover, err = parseQueueIDs(resp["recover_ids"])
	if err != nil {
		return nil, nil, err
	}
	return ready, recover, nil
}

// Recovery fetches and strictly validates the proposal for a previously claimed request.
func (c *Client) Recovery(ctx context.Context, requestID string) (*policy.Proposal, error) {
	normID, err := policy.ParseUUID(requestID)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "request_id must be a UUID")
	}
	resp, err := c.call(ctx, http.MethodGet, Prefix+"/"+normID+"/recovery", nil, nil, true)
	if err != nil {
		return nil, err
	}
	rawProposal, ok := resp["proposal"].(map[string]any)
	if !ok || rawProposal == nil {
		return nil, unifi.NewError(unifi.CodeBrokerInvalid, "broker returned an invalid recovery proposal")
	}
	parsed, err := policy.ParseProposal(rawProposal)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeBrokerInvalid, "broker returned an invalid recovery proposal")
	}
	return parsed, nil
}

// Claim atomically claims one approved request using the executor capabilities header.
func (c *Client) Claim(ctx context.Context, requestID string) (map[string]any, error) {
	normID, err := policy.ParseUUID(requestID)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "request_id must be a UUID")
	}
	return c.call(ctx, http.MethodPost, Prefix+"/"+normID+"/claim", nil, nil, true)
}

// Report posts the execution or reconciliation outcome for requestID.
func (c *Client) Report(ctx context.Context, requestID string, outcome map[string]any) error {
	normID, err := policy.ParseUUID(requestID)
	if err != nil {
		return unifi.NewError(unifi.CodeInputInvalid, "request_id must be a UUID")
	}
	_, err = c.call(ctx, http.MethodPost, Prefix+"/"+normID+"/result", nil, outcome, false)
	return err
}

func parseQueueIDs(raw any) ([]string, error) {
	items, ok := raw.([]any)
	if !ok || items == nil || len(items) > MaxQueueIDs {
		return nil, unifi.NewError(unifi.CodeBrokerInvalid, "broker returned an invalid queue")
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, unifi.NewError(unifi.CodeBrokerInvalid, "broker returned an invalid request ID")
		}
		norm, err := policy.ParseUUID(s)
		if err != nil {
			return nil, unifi.NewError(unifi.CodeBrokerInvalid, "broker returned an invalid request ID")
		}
		out = append(out, norm)
	}
	return out, nil
}

var (
	allowedReorderStatuses = map[string]struct{}{
		"none":                    {},
		"verified":                {},
		"skipped_already_matched": {},
		"uncertain":               {},
		"not_attempted":           {},
	}
	allowedBatchStepOps = map[string]struct{}{
		policy.OpCreate: {},
		policy.OpUpdate: {},
		policy.OpDelete: {},
	}
	allowedBatchStepStatuses = map[string]struct{}{
		"verified":      {},
		"uncertain":     {},
		"not_attempted": {},
	}
)

// ParseRequestResult validates an allowlisted broker RequestResult payload.
// Exported for fuzz testing; callers outside broker tests normally use Status/ListRequests.
func ParseRequestResult(raw any, allowSummary bool) (*RequestResult, error) {
	return parseRequestResult(raw, allowSummary)
}

func parseRequestResult(raw any, allowSummary bool) (*RequestResult, error) {
	if raw == nil {
		return nil, nil
	}
	obj, ok := raw.(map[string]any)
	if !ok || obj == nil {
		return nil, unifi.NewError(unifi.CodeBrokerInvalid, "broker returned an invalid outcome")
	}
	rawBatch, hasBatch := obj["batch"]
	if hasBatch && rawBatch != nil {
		if obj["observed_policy_id"] != nil || obj["observed_list_id"] != nil {
			return nil, unifi.NewError(unifi.CodeBrokerInvalid, "broker returned conflicting single-op and batch outcome fields")
		}
		batch, err := parseBatchResult(rawBatch, allowSummary)
		if err != nil {
			return nil, err
		}
		return &RequestResult{
			State: optionalString(obj["state"]),
			Code:  optionalString(obj["code"]),
			Batch: batch,
		}, nil
	}
	_, hasPol := obj["observed_policy_id"]
	_, hasList := obj["observed_list_id"]
	return &RequestResult{
		State:            optionalString(obj["state"]),
		Code:             optionalString(obj["code"]),
		ObservedPolicyID: optionalString(obj["observed_policy_id"]),
		ObservedListID:   optionalString(obj["observed_list_id"]),
		omitObservedIDs:  !hasPol && !hasList,
	}, nil
}

func parseBatchResult(raw any, allowSummary bool) (*BatchResult, error) {
	invalid := func() (*BatchResult, error) {
		return nil, unifi.NewError(unifi.CodeBrokerInvalid, "broker returned an invalid batch outcome")
	}
	obj, ok := raw.(map[string]any)
	if !ok || obj == nil {
		return invalid()
	}
	stepsTotal, ok := strictIntRange(obj["steps_total"], 1, policy.MaxBatchSteps)
	if !ok {
		return invalid()
	}
	stepsAttempted, ok := strictIntRange(obj["steps_attempted"], 0, stepsTotal)
	if !ok {
		return invalid()
	}
	stepsVerified, ok := strictIntRange(obj["steps_verified"], 0, stepsAttempted)
	if !ok {
		return invalid()
	}
	reorderStatus, ok := obj["reorder_status"].(string)
	if !ok {
		return invalid()
	}
	if _, valid := allowedReorderStatuses[reorderStatus]; !valid {
		return invalid()
	}
	var failedStepIndex *int
	if rawFailed, present := obj["failed_step_index"]; present && rawFailed != nil {
		idx, ok := strictIntRange(rawFailed, 0, stepsTotal-1)
		if !ok {
			return invalid()
		}
		failedStepIndex = &idx
	}

	var created []BatchCreatedID
	if rawCreated, present := obj["created_policy_ids"]; !present || rawCreated == nil {
		if !allowSummary {
			return invalid()
		}
	} else {
		parsed, err := parseBatchCreatedIDs(rawCreated, stepsTotal)
		if err != nil {
			return invalid()
		}
		created = parsed
	}
	var updated []string
	if rawUpdated, present := obj["updated_policy_ids"]; !present || rawUpdated == nil {
		if !allowSummary {
			return invalid()
		}
	} else {
		parsed, err := parseBatchUUIDSlice(rawUpdated)
		if err != nil {
			return invalid()
		}
		updated = parsed
	}
	var deleted []string
	if rawDeleted, present := obj["deleted_policy_ids"]; !present || rawDeleted == nil {
		if !allowSummary {
			return invalid()
		}
	} else {
		parsed, err := parseBatchUUIDSlice(rawDeleted)
		if err != nil {
			return invalid()
		}
		deleted = parsed
	}
	if len(created)+len(updated)+len(deleted) > stepsVerified {
		return invalid()
	}

	var steps []BatchStepResult
	rawSteps, hasSteps := obj["steps"]
	if !hasSteps || rawSteps == nil {
		if !allowSummary {
			return invalid()
		}
	} else {
		items, ok := rawSteps.([]any)
		if !ok || items == nil || len(items) != stepsTotal {
			return invalid()
		}
		steps = make([]BatchStepResult, 0, len(items))
		verifiedCount := 0
		uncertainCount := 0
		expectedCreated := make([]BatchCreatedID, 0)
		expectedUpdated := make([]string, 0)
		expectedDeleted := make([]string, 0)
		for i, item := range items {
			sobj, ok := item.(map[string]any)
			if !ok || sobj == nil {
				return invalid()
			}
			idx, ok := strictIntRange(sobj["index"], 0, stepsTotal-1)
			if !ok || idx != i {
				return invalid()
			}
			op, ok := sobj["op"].(string)
			if !ok {
				return invalid()
			}
			if _, valid := allowedBatchStepOps[op]; !valid {
				return invalid()
			}
			status, ok := sobj["status"].(string)
			if !ok {
				return invalid()
			}
			if _, valid := allowedBatchStepStatuses[status]; !valid {
				return invalid()
			}
			var clientRef *string
			if rawRef, present := sobj["client_ref"]; present {
				if op != policy.OpCreate {
					return invalid()
				}
				if rawRef != nil {
					refStr, ok := rawRef.(string)
					if !ok {
						return invalid()
					}
					normRef, err := policy.ParseClientRef(refStr)
					if err != nil {
						return invalid()
					}
					clientRef = &normRef
				}
			}
			var polID *string
			if rawPID, present := sobj["policy_id"]; present && rawPID != nil {
				pidStr, ok := rawPID.(string)
				if !ok {
					return invalid()
				}
				normPID, err := policy.ParseUUID(pidStr)
				if err != nil {
					return invalid()
				}
				polID = &normPID
			}
			if op != policy.OpCreate && polID == nil {
				return invalid()
			}
			if op == policy.OpCreate && status == "verified" && polID == nil {
				return invalid()
			}
			steps = append(steps, BatchStepResult{
				Index:     idx,
				Op:        op,
				ClientRef: clientRef,
				PolicyID:  polID,
				Status:    status,
			})
			switch status {
			case "verified":
				verifiedCount++
				switch op {
				case policy.OpCreate:
					expectedCreated = append(expectedCreated, BatchCreatedID{
						StepIndex: idx,
						ClientRef: clientRef,
						PolicyID:  *polID,
					})
				case policy.OpUpdate:
					expectedUpdated = append(expectedUpdated, *polID)
				case policy.OpDelete:
					expectedDeleted = append(expectedDeleted, *polID)
				}
			case "uncertain":
				uncertainCount++
			}
		}
		if verifiedCount != stepsVerified || verifiedCount+uncertainCount != stepsAttempted {
			return invalid()
		}
		if failedStepIndex != nil && steps[*failedStepIndex].Status == "verified" {
			return invalid()
		}
		if created != nil && !equalBatchCreatedIDs(created, expectedCreated) {
			return invalid()
		}
		if updated != nil && !slices.Equal(updated, expectedUpdated) {
			return invalid()
		}
		if deleted != nil && !slices.Equal(deleted, expectedDeleted) {
			return invalid()
		}
	}

	return &BatchResult{
		CreatedPolicyIDs: created,
		UpdatedPolicyIDs: updated,
		DeletedPolicyIDs: deleted,
		ReorderStatus:    reorderStatus,
		StepsTotal:       stepsTotal,
		StepsAttempted:   stepsAttempted,
		StepsVerified:    stepsVerified,
		FailedStepIndex:  failedStepIndex,
		Steps:            steps,
	}, nil
}

func equalBatchCreatedIDs(a, b []BatchCreatedID) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].StepIndex != b[i].StepIndex || a[i].PolicyID != b[i].PolicyID {
			return false
		}
		if (a[i].ClientRef == nil) != (b[i].ClientRef == nil) {
			return false
		}
		if a[i].ClientRef != nil && *a[i].ClientRef != *b[i].ClientRef {
			return false
		}
	}
	return true
}

func parseBatchCreatedIDs(raw any, stepsTotal int) ([]BatchCreatedID, error) {
	items, ok := raw.([]any)
	if !ok || items == nil || len(items) > policy.MaxBatchSteps {
		return nil, errors.New("invalid created_policy_ids")
	}
	out := make([]BatchCreatedID, 0, len(items))
	seenPol := make(map[string]struct{}, len(items))
	seenStep := make(map[int]struct{}, len(items))
	for _, item := range items {
		obj, ok := item.(map[string]any)
		if !ok || obj == nil {
			return nil, errors.New("invalid created_policy_ids entry")
		}
		stepIdx, ok := strictIntRange(obj["step_index"], 0, stepsTotal-1)
		if !ok {
			return nil, errors.New("invalid created_policy_ids step_index")
		}
		if _, dup := seenStep[stepIdx]; dup {
			return nil, errors.New("duplicate created_policy_ids step_index")
		}
		seenStep[stepIdx] = struct{}{}
		var clientRef *string
		if rawRef, present := obj["client_ref"]; present && rawRef != nil {
			refStr, ok := rawRef.(string)
			if !ok {
				return nil, errors.New("invalid created_policy_ids client_ref")
			}
			normRef, err := policy.ParseClientRef(refStr)
			if err != nil {
				return nil, errors.New("invalid created_policy_ids client_ref")
			}
			clientRef = &normRef
		}
		rawPID, ok := obj["policy_id"].(string)
		if !ok {
			return nil, errors.New("invalid created_policy_ids policy_id")
		}
		polID, err := policy.ParseUUID(rawPID)
		if err != nil {
			return nil, errors.New("invalid created_policy_ids policy_id")
		}
		if _, dup := seenPol[polID]; dup {
			return nil, errors.New("duplicate created_policy_ids policy_id")
		}
		seenPol[polID] = struct{}{}
		out = append(out, BatchCreatedID{
			StepIndex: stepIdx,
			ClientRef: clientRef,
			PolicyID:  polID,
		})
	}
	return out, nil
}

func parseBatchUUIDSlice(raw any) ([]string, error) {
	items, ok := raw.([]any)
	if !ok || items == nil || len(items) > policy.MaxBatchSteps {
		return nil, errors.New("invalid uuid slice")
	}
	out := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, errors.New("invalid uuid entry")
		}
		norm, err := policy.ParseUUID(s)
		if err != nil {
			return nil, errors.New("invalid uuid entry")
		}
		if _, dup := seen[norm]; dup {
			return nil, errors.New("duplicate uuid entry")
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

func strictIntRange(raw any, minVal, maxVal int) (int, bool) {
	v, ok := strictInt64(raw)
	if !ok || v < int64(minVal) || v > int64(maxVal) {
		return 0, false
	}
	return int(v), true
}

func optionalString(raw any) *string {
	s, ok := raw.(string)
	if !ok {
		return nil
	}
	return &s
}

func allowScalarTime(raw any) any {
	switch tv := raw.(type) {
	case string, int64, float64:
		return tv
	default:
		return nil
	}
}
