package unifi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// APISchema identifies read-only tool envelopes.
	APISchema = "unifi-read.v1"
	// PageLimit is the Integration API page size used for paged collection reads.
	PageLimit = 200
	// MaxSelectorItems caps selector array lengths.
	MaxSelectorItems = 200
	// MaxItemsPerFamily bounds total items collected per API family.
	MaxItemsPerFamily = 2000
	// MaxResponseBytes caps upstream controller response bodies at 1 MiB.
	MaxResponseBytes = 1 << 20
	// DefaultTimeoutSeconds is the default controller HTTP timeout.
	DefaultTimeoutSeconds = 10
	// MaxDetailConcurrency bounds parallel per-item detail fetches.
	MaxDetailConcurrency = 4
)

var errPinnedCert = errors.New("pinned certificate verification failed")

// Config holds validated settings for a UniFi Network Integration API client.
type Config struct {
	BaseURL          string
	APIKey           string
	CertificatePEM   string
	Timeout          time.Duration
	MaxResponseBytes int
}

// NewConfig validates controller URL, API key, optional leaf pin PEM, and timeout.
// Validation errors name the offending setting and never echo input or secret values.
func NewConfig(baseURL, apiKey, certPEM string, timeoutSeconds int, apiKeySetting string) (Config, error) {
	trimmedURL := strings.TrimSpace(baseURL)
	if trimmedURL == "" {
		return Config{}, NewSettingError(CodeAPINotConfigured, "UNIFI_NETWORK_URL", "not set")
	}
	parsed, err := url.Parse(trimmedURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return Config{}, NewSettingError(CodeAPINotConfigured, "UNIFI_NETWORK_URL", "must be an HTTPS origin without query, fragment, or credentials")
	}
	if portText := parsed.Port(); portText != "" {
		port, perr := strconv.Atoi(portText)
		if perr != nil || port < 1 || port > 65535 {
			return Config{}, NewSettingError(CodeAPINotConfigured, "UNIFI_NETWORK_URL", "must specify a valid port from 1 to 65535")
		}
	}
	setting := strings.TrimSpace(apiKeySetting)
	if setting == "" {
		setting = "UNIFI_NETWORK_API_KEY"
	}
	trimmedKey := strings.TrimSpace(apiKey)
	if trimmedKey == "" {
		return Config{}, NewSettingError(CodeAPINotConfigured, setting, "not set")
	}
	if timeoutSeconds < 1 || timeoutSeconds > 60 {
		return Config{}, NewSettingError(CodeAPINotConfigured, "UNIFI_NETWORK_TIMEOUT_SECONDS", "must be an integer from 1 to 60 seconds")
	}
	return Config{
		BaseURL:          strings.TrimRight(parsed.String(), "/"),
		APIKey:           trimmedKey,
		CertificatePEM:   certPEM,
		Timeout:          time.Duration(timeoutSeconds) * time.Second,
		MaxResponseBytes: MaxResponseBytes,
	}, nil
}

// Client is a pooled HTTPS client for the UniFi Network Integration API.
type Client struct {
	cfg        Config
	transport  *http.Transport
	httpClient *http.Client
	now        func() time.Time
}

// NewClient constructs a Client backed by one persistent http.Transport.
// Proxies and redirects are always disabled. When cfg.CertificatePEM is non-empty,
// only a single unexpired PEM leaf certificate matching exact DER bytes is accepted.
func NewClient(cfg Config) (*Client, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeoutSeconds * time.Second
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = MaxResponseBytes
	}
	nowFn := func() time.Time { return time.Now().UTC() }
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CertificatePEM != "" {
		pinned, err := parseLeafPin(cfg.CertificatePEM)
		if err != nil {
			return nil, err
		}
		// InsecureSkipVerify is used solely so self-signed controllers without IP SANs
		// can be verified strictly by exact leaf DER bytes and validity window below.
		tlsCfg = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, //nolint:gosec // Enforced by exact leaf DER pinning in VerifyPeerCertificate.
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 || !bytes.Equal(rawCerts[0], pinned.Raw) {
					return errPinnedCert
				}
				now := nowFn()
				if now.Before(pinned.NotBefore) || now.After(pinned.NotAfter) {
					return errPinnedCert
				}
				return nil
			},
		}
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
		now:        nowFn,
	}, nil
}

func parseLeafPin(rawPEM string) (*x509.Certificate, error) {
	if strings.TrimSpace(rawPEM) == "" {
		return nil, NewError(CodeTLSFailed, "controller certificate pin is empty")
	}
	block, rest := pem.Decode([]byte(rawPEM))
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		return nil, NewError(CodeTLSFailed, "one controller certificate pin is required")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, NewError(CodeTLSFailed, "controller certificate pin is invalid")
	}
	return cert, nil
}

// CloseIdleConnections releases idle keep-alive connections held by the shared transport.
func (c *Client) CloseIdleConnections() {
	c.transport.CloseIdleConnections()
}

// Get sends a bounded HTTPS GET request to a /v1/ endpoint.
func (c *Client) Get(ctx context.Context, path string, query url.Values) (map[string]any, error) {
	return c.Request(ctx, http.MethodGet, path, query, nil)
}

// Request sends one authenticated HTTPS request to a /v1/ endpoint with strict bounds.
func (c *Client) Request(ctx context.Context, method, path string, query url.Values, body any) (map[string]any, error) {
	if !isSafeAPIPath(path) {
		return nil, NewError(CodeAPIUnsupported, "refused non-contract endpoint")
	}
	fullURL := c.cfg.BaseURL + path
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}
	var bodyReader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, NewError(CodeInputInvalid, "request body could not be encoded as JSON")
		}
		bodyReader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, NewError(CodeAPINotConfigured, "controller request URL is invalid")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-API-Key", c.cfg.APIKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		if isTLSError(err) {
			return nil, NewError(CodeTLSFailed, "controller certificate verification failed")
		}
		return nil, NewError(CodeUpstreamUnavailable, "controller request failed")
	}
	// Read-only response body; close errors after reading do not change the parsed result.
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, &APIError{
			Code:       CodeUpstreamUnavailable,
			Detail:     "controller redirect refused",
			HTTPStatus: resp.StatusCode,
		}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, &APIError{
			Code:       CodeAuthFailed,
			Detail:     fmt.Sprintf("controller returned HTTP %d", resp.StatusCode),
			HTTPStatus: resp.StatusCode,
		}
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, &APIError{
			Code:       CodeAPIUnsupported,
			Detail:     "controller endpoint is unavailable",
			HTTPStatus: resp.StatusCode,
		}
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, &APIError{
			Code:       CodeRateLimited,
			Detail:     "controller rate limit reached",
			HTTPStatus: resp.StatusCode,
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{
			Code:       CodeUpstreamUnavailable,
			Detail:     fmt.Sprintf("controller returned HTTP %d", resp.StatusCode),
			HTTPStatus: resp.StatusCode,
		}
	}

	payload, err := io.ReadAll(io.LimitReader(resp.Body, int64(c.cfg.MaxResponseBytes)+1))
	if err != nil {
		return nil, NewError(CodeUpstreamUnavailable, "controller response read failed")
	}
	if len(payload) > c.cfg.MaxResponseBytes {
		return nil, NewError(CodeResponseInvalid, "controller response exceeded the 1 MiB bound")
	}
	if method == http.MethodDelete && len(payload) == 0 {
		return map[string]any{}, nil
	}
	obj, err := decodeControllerObject(payload)
	if err != nil {
		return nil, err
	}
	return obj, nil
}

func decodeControllerObject(payload []byte) (map[string]any, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(payload), jsontext.AllowDuplicateNames(true))
	val, err := readControllerValue(dec)
	if err != nil {
		return nil, NewError(CodeResponseInvalid, "controller response was not valid JSON")
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, NewError(CodeResponseInvalid, "controller response was not valid JSON")
	}
	obj, ok := val.(map[string]any)
	if !ok || obj == nil {
		return nil, NewError(CodeResponseInvalid, "controller response was not an object")
	}
	return obj, nil
}

func readControllerValue(dec *jsontext.Decoder) (any, error) {
	tok, err := dec.ReadToken()
	if err != nil {
		return nil, err
	}
	switch tok.Kind() {
	case 'n':
		return nil, nil
	case 't', 'f':
		return tok.Bool(), nil
	case '"':
		return tok.String(), nil
	case '0':
		raw := tok.String()
		if !strings.ContainsAny(raw, ".eE") {
			if i, err := strconv.ParseInt(raw, 10, 64); err == nil {
				return i, nil
			}
		}
		f, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return nil, err
		}
		return f, nil
	case '[':
		out := make([]any, 0)
		for dec.PeekKind() != ']' {
			if dec.PeekKind() == 0 {
				return nil, io.ErrUnexpectedEOF
			}
			item, err := readControllerValue(dec)
			if err != nil {
				return nil, err
			}
			out = append(out, item)
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, err
		}
		return out, nil
	case '{':
		out := make(map[string]any)
		for dec.PeekKind() != '}' {
			if dec.PeekKind() == 0 {
				return nil, io.ErrUnexpectedEOF
			}
			keyTok, err := dec.ReadToken()
			if err != nil || keyTok.Kind() != '"' {
				return nil, errors.New("object key must be a string")
			}
			key := keyTok.String()
			val, err := readControllerValue(dec)
			if err != nil {
				return nil, err
			}
			// Accept duplicate keys (last value wins) for external controller API payloads.
			out[key] = val
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, err
		}
		return out, nil
	default:
		return nil, errors.New("unexpected JSON token")
	}
}

func isSafeAPIPath(path string) bool {
	if !strings.HasPrefix(path, "/v1/") {
		return false
	}
	if strings.Contains(path, "..") || strings.ContainsAny(path, `\?#`) {
		return false
	}
	lower := strings.ToLower(path)
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return false
	}
	unescaped, err := url.PathUnescape(path)
	if err != nil || strings.Contains(unescaped, "..") || strings.ContainsRune(unescaped, '\\') {
		return false
	}
	return true
}

func isTLSError(err error) bool {
	if errors.Is(err, errPinnedCert) {
		return true
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return true
	}
	if _, ok := errors.AsType[tls.RecordHeaderError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.CertificateInvalidError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.SystemRootsError](err); ok {
		return true
	}
	return false
}

// PageResult holds items collected from a bounded paged collection read.
type PageResult struct {
	Items     []map[string]any
	Total     int
	Truncated bool
}

// GetAll reads up to MaxItemsPerFamily objects from a paged /v1/ collection endpoint.
func (c *Client) GetAll(ctx context.Context, path string, extraQuery url.Values) (PageResult, error) {
	items := make([]map[string]any, 0)
	offset := 0
	total := 0
	for offset < MaxItemsPerFamily {
		q := make(url.Values, len(extraQuery)+2)
		maps.Copy(q, extraQuery)
		q.Set("offset", strconv.Itoa(offset))
		q.Set("limit", strconv.Itoa(PageLimit))
		payload, err := c.Get(ctx, path, q)
		if err != nil {
			return PageResult{}, err
		}
		rawPage, ok := payload["data"].([]any)
		if !ok {
			return PageResult{}, NewError(CodeResponseInvalid, fmt.Sprintf("%s data was not a list", path))
		}
		for _, member := range rawPage {
			if obj, ok := member.(map[string]any); ok && obj != nil {
				items = append(items, obj)
			}
		}
		if reported, ok := asNonNegativeInt(payload["totalCount"]); ok {
			total = reported
		} else {
			total = len(items)
		}
		if len(rawPage) == 0 || len(items) >= total {
			break
		}
		offset += len(rawPage)
	}
	exceeded := len(items) > MaxItemsPerFamily
	if exceeded {
		items = items[:MaxItemsPerFamily]
	}
	truncated := exceeded || total > len(items)
	return PageResult{Items: items, Total: total, Truncated: truncated}, nil
}

// GetAllFiltered attempts a server-side ?filter= read and falls back to an unfiltered
// paged read only if the controller rejects the filter with HTTP 400 or 404.
func (c *Client) GetAllFiltered(ctx context.Context, path, filterExpr string) (PageResult, error) {
	if filterExpr == "" {
		return c.GetAll(ctx, path, nil)
	}
	result, err := c.GetAll(ctx, path, url.Values{"filter": {filterExpr}})
	if err == nil {
		return result, nil
	}
	if apiErr, ok := errors.AsType[*APIError](err); ok &&
		(apiErr.Code == CodeAPIUnsupported || apiErr.HTTPStatus == http.StatusBadRequest) {
		return c.GetAll(ctx, path, nil)
	}
	return PageResult{}, err
}

// FetchConcurrent runs fetch over ids with bounded concurrency (clamped to [1, MaxDetailConcurrency]).
// Results preserve input order. UNIFI_API_UNSUPPORTED degrades the item to present[i]=false;
// any other error cancels sibling fetches and is returned after all workers exit.
func FetchConcurrent[T any](ctx context.Context, ids []string, concurrency int, fetch func(context.Context, string) (T, error)) ([]T, []bool, error) {
	results := make([]T, len(ids))
	present := make([]bool, len(ids))
	if len(ids) == 0 {
		return results, present, nil
	}
	limit := min(max(1, concurrency), MaxDetailConcurrency)
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	sem := make(chan struct{}, limit)
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	for i, id := range ids {
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
			case <-workCtx.Done():
				return
			}
			defer func() { <-sem }()
			defer func() {
				if cause := recover(); cause != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = &WorkerPanicError{Cause: cause, Stack: debug.Stack()}
						cancel()
					}
					mu.Unlock()
				}
			}()
			if workCtx.Err() != nil {
				return
			}
			val, err := fetch(workCtx, id)
			if err != nil {
				if CodeOf(err) == CodeAPIUnsupported {
					return
				}
				mu.Lock()
				if firstErr == nil {
					firstErr = err
					cancel()
				}
				mu.Unlock()
				return
			}
			results[i] = val
			present[i] = true
		})
	}
	wg.Wait()
	if firstErr != nil {
		return nil, nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return results, present, nil
}

func asNonNegativeInt(v any) (int, bool) {
	switch tv := v.(type) {
	case int:
		return tv, tv >= 0 && tv <= math.MaxInt32
	case int64:
		if tv < 0 || tv > math.MaxInt32 {
			return 0, false
		}
		return int(tv), true
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) || tv < 0 || math.Trunc(tv) != tv || tv > float64(math.MaxInt32) {
			return 0, false
		}
		n := int64(tv)
		if n < 0 || n > math.MaxInt32 {
			return 0, false
		}
		return int(n), true
	default:
		return 0, false
	}
}
