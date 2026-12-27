package zen

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"eucli-box-provider-plugins/provider-plugins/opencode-zen-free/internal/protocol"
)

const (
	relistAfter                = 60 * time.Second
	defaultDiscoveryTimeout    = 15 * time.Second
	defaultVersionProbeTimeout = 3 * time.Second
	limitNote                  = " (OpenCode Zen's free tier gives requests it doesn't take for OpenCode's own a small allowance a day, then this 429 until 00:00 UTC.)"
)

type Options struct {
	BaseURL             string
	CatalogURL          string
	DocsURL             string
	VersionURL          string
	HTTPClient          *http.Client
	DiscoveryTimeout    time.Duration
	VersionProbeTimeout time.Duration
}

type Driver struct {
	baseURL             string
	catalogURL          string
	docsURL             string
	versionURL          string
	client              *http.Client
	discoveryTimeout    time.Duration
	versionProbeTimeout time.Duration
	identity            *identityTracker

	mu        sync.Mutex
	known     map[string]DiscoveredModel
	metadata  CatalogProvider
	protocols map[string]string
	listed    bool
	listedAt  time.Time
	version   string
	versionAt time.Time
}

func NewDriver(opts Options) *Driver {
	base := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if base == "" {
		base = DefaultBaseURL
	}
	catalog := strings.TrimRight(strings.TrimSpace(opts.CatalogURL), "/")
	if catalog == "" {
		catalog = DefaultCatalogURL
	}
	docs := strings.TrimRight(strings.TrimSpace(opts.DocsURL), "/")
	if docs == "" {
		docs = DefaultDocsURL
	}
	versionURL := strings.TrimSpace(opts.VersionURL)
	if versionURL == "" && base == DefaultBaseURL {
		versionURL = DefaultVersionURL
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{}
	}
	discoveryTimeout := opts.DiscoveryTimeout
	if discoveryTimeout <= 0 {
		discoveryTimeout = defaultDiscoveryTimeout
	}
	versionProbeTimeout := opts.VersionProbeTimeout
	if versionProbeTimeout <= 0 {
		versionProbeTimeout = defaultVersionProbeTimeout
	}
	meta := BootstrapProvider()
	protos := BootstrapProtocols()
	ids := make([]string, 0, len(meta.Models))
	for id := range meta.Models {
		ids = append(ids, id)
	}
	return &Driver{
		baseURL:             base,
		catalogURL:          catalog,
		docsURL:             docs,
		versionURL:          versionURL,
		client:              client,
		discoveryTimeout:    discoveryTimeout,
		versionProbeTimeout: versionProbeTimeout,
		identity:            newIdentityTracker(),
		known:               BuildModels(ids, meta, protos),
		metadata:            meta,
		protocols:           protos,
		version:             DefaultOpenCodeV,
	}
}

func (d *Driver) Configure(_ string, _ map[string]any) {}

func (d *Driver) AuthStart(_ context.Context, _ protocol.InstanceContext, _ string, _ map[string]any) (protocol.AuthResult, error) {
	return protocol.AuthResult{Status: "completed", Authenticated: true, Message: "OpenCode Zen Free 无需登录"}, nil
}

func (d *Driver) AuthPoll(_ context.Context, _ protocol.InstanceContext, _ string) (protocol.AuthResult, error) {
	return protocol.AuthResult{Status: "completed", Authenticated: true, Message: "OpenCode Zen Free 无需登录"}, nil
}

func (d *Driver) AuthStatus(_ context.Context, _ protocol.InstanceContext) (protocol.AuthResult, error) {
	return protocol.AuthResult{Authenticated: true, AccountLabel: "公共免费通道", Message: "OpenCode Zen Free 无需登录"}, nil
}

func (d *Driver) AuthLogout(_ context.Context, _ protocol.InstanceContext) error {
	return nil
}

func (d *Driver) currentVersion(ctx context.Context) string {
	d.mu.Lock()
	ver := d.version
	url := d.versionURL
	stale := url != "" && (d.versionAt.IsZero() || time.Since(d.versionAt) >= versionEvery)
	d.mu.Unlock()
	if !stale {
		return ver
	}
	found := fetchLatestVersion(ctx, d.client, url, ver, d.versionProbeTimeout)
	d.mu.Lock()
	if found != "" {
		d.version = found
	}
	d.versionAt = time.Now()
	ver = d.version
	d.mu.Unlock()
	return ver
}

func (d *Driver) fetchModelListing(ctx context.Context, ver string) ([]string, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, d.discoveryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, d.baseURL+"/models", nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("Authorization", "Bearer public")
	req.Header.Set("User-Agent", UserAgent(ver))
	req.Header.Set("x-opencode-client", "cli")
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, false
	}
	var payload struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, false
	}
	ids := make([]string, 0, len(payload.Data))
	for _, item := range payload.Data {
		if id := strings.TrimSpace(item.ID); id != "" {
			ids = append(ids, id)
		}
	}
	return ids, true
}

func (d *Driver) fetchCatalogProvider(ctx context.Context) (CatalogProvider, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, d.discoveryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, d.catalogURL, nil)
	if err != nil {
		return CatalogProvider{}, false
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return CatalogProvider{}, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CatalogProvider{}, false
	}
	var payload struct {
		OpenCode *CatalogProvider `json:"opencode"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil || payload.OpenCode == nil || len(payload.OpenCode.Models) == 0 {
		return CatalogProvider{}, false
	}
	return *payload.OpenCode, true
}

func (d *Driver) fetchDocsProtocols(ctx context.Context) (map[string]string, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, d.discoveryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, d.docsURL, nil)
	if err != nil {
		return nil, false
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, false
	}
	parsed := ParseProtocolDocs(string(raw))
	if len(parsed) == 0 {
		return nil, false
	}
	return parsed, true
}

func (d *Driver) discover(ctx context.Context) map[string]DiscoveredModel {
	ver := d.currentVersion(ctx)
	var (
		wg            sync.WaitGroup
		listingIDs    []string
		listingOK     bool
		catalogProv   CatalogProvider
		catalogOK     bool
		docsProtocols map[string]string
		docsOK        bool
	)

	wg.Add(3)
	go func() {
		defer wg.Done()
		listingIDs, listingOK = d.fetchModelListing(ctx, ver)
	}()
	go func() {
		defer wg.Done()
		catalogProv, catalogOK = d.fetchCatalogProvider(ctx)
	}()
	go func() {
		defer wg.Done()
		docsProtocols, docsOK = d.fetchDocsProtocols(ctx)
	}()
	wg.Wait()

	d.mu.Lock()
	defer d.mu.Unlock()
	return d.mergeDiscoveredLocked(listingIDs, listingOK, catalogProv, catalogOK, docsProtocols, docsOK)
}

func (d *Driver) mergeDiscoveredLocked(
	listingIDs []string,
	listingOK bool,
	catalogProv CatalogProvider,
	catalogOK bool,
	docsProtocols map[string]string,
	docsOK bool,
) map[string]DiscoveredModel {
	if catalogOK {
		d.metadata = catalogProv
	}
	if docsOK {
		merged := BootstrapProtocols()
		for k, v := range docsProtocols {
			merged[k] = v
		}
		d.protocols = merged
	}
	if !listingOK {
		if catalogOK {
			d.pruneRetiredKnownLocked()
		}
		return copyModels(d.known)
	}
	discovered := BuildModels(listingIDs, d.metadata, d.protocols)
	if !catalogOK || !docsOK {
		d.preserveKnownFallbackLocked(listingIDs, discovered)
	}
	d.known = discovered
	d.listed = true
	d.listedAt = time.Now()
	return copyModels(d.known)
}

func (d *Driver) pruneRetiredKnownLocked() {
	for id := range d.known {
		if raw, exists := d.metadata.Models[id]; exists && IsRetired(raw) {
			delete(d.known, id)
		}
	}
}

func (d *Driver) preserveKnownFallbackLocked(listingIDs []string, discovered map[string]DiscoveredModel) {
	for _, id := range listingIDs {
		_, inDisc := discovered[id]
		_, inMeta := d.metadata.Models[id]
		_, inProto := d.protocols[id]
		if inDisc || inMeta || inProto {
			continue
		}
		if prev, ok := d.known[id]; ok {
			discovered[id] = prev
		}
	}
}

func copyModels(src map[string]DiscoveredModel) map[string]DiscoveredModel {
	out := make(map[string]DiscoveredModel, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func (d *Driver) ListModels(ctx context.Context, _ protocol.InstanceContext) ([]protocol.ModelEntry, error) {
	models := d.discover(ctx)
	return ToModelEntries(models), nil
}

func (d *Driver) resolveWireProtocol(req protocol.HTTPRequest) (string, error) {
	switch req.Protocol {
	case "anthropic_latest", "anthropic_legacy", "anthropic":
		return ProtoAnthropic, nil
	case "openai", "":
		if strings.HasSuffix(strings.TrimSpace(req.Path), "/messages") {
			return ProtoAnthropic, nil
		}
		return ProtoChat, nil
	default:
		return "", fmt.Errorf("unsupported protocol %q for opencode-zen-free", req.Protocol)
	}
}

func (d *Driver) prepareUpstream(ctx context.Context, req protocol.HTTPRequest) (*http.Request, string, ToolPolicy, *protocol.HTTPResponse, error) {
	wireProto, err := d.resolveWireProtocol(req)
	if err != nil {
		return nil, "", ToolPolicy{}, nil, err
	}
	var body map[string]any
	dec := json.NewDecoder(bytes.NewReader(req.Body))
	dec.UseNumber()
	if err := dec.Decode(&body); err != nil {
		return nil, "", ToolPolicy{}, nil, fmt.Errorf("expected JSON request object: %w", err)
	}
	modelID, _ := body["model"].(string)
	if strings.TrimSpace(modelID) == "" {
		modelID = req.ModelID
	}

	d.mu.Lock()
	model, ok := d.known[modelID]
	needDiscover := !ok && (!d.listed || time.Since(d.listedAt) >= relistAfter)
	d.mu.Unlock()
	if needDiscover {
		models := d.discover(ctx)
		model, ok = models[modelID]
	}
	if !ok {
		d.mu.Lock()
		freeIDs := make([]string, 0, len(d.known))
		for id := range d.known {
			freeIDs = append(freeIDs, id)
		}
		d.mu.Unlock()
		sort.Strings(freeIDs)
		freeList := strings.Join(freeIDs, ", ")
		if freeList == "" {
			freeList = "none"
		}
		payload, _ := json.Marshal(map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    "not_found_error",
				"message": fmt.Sprintf("Model %s is not available as an OpenCode Zen free model now. Free models: %s.", modelID, freeList),
			},
		})
		return nil, "", ToolPolicy{}, &protocol.HTTPResponse{
			StatusCode: http.StatusNotFound,
			Headers:    map[string][]string{"Content-Type": {"application/json"}},
			Body:       payload,
		}, nil
	}
	if model.WireProtocol != wireProto {
		return nil, "", ToolPolicy{}, nil, fmt.Errorf("model %q requires %s protocol, not %s", modelID, model.BoxProtocol, req.Protocol)
	}

	body["stream"] = true
	policy, err := NormalizeTools(body, wireProto)
	if err != nil {
		return nil, "", ToolPolicy{}, nil, err
	}
	fallbackDir, _ := req.Instance.InstanceConfig["workingDirectory"].(string)
	if strings.TrimSpace(fallbackDir) == "" {
		if home, err := os.UserHomeDir(); err == nil {
			fallbackDir = home
		}
	}
	dir := AddEnvironment(body, wireProto, fallbackDir)
	if wireProto == ProtoChat {
		streamOpts, _ := body["stream_options"].(map[string]any)
		if streamOpts == nil {
			streamOpts = map[string]any{}
		}
		streamOpts["include_usage"] = true
		body["stream_options"] = streamOpts
	}

	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, "", ToolPolicy{}, nil, err
	}

	upstreamBase := d.baseURL
	if upstreamBase == DefaultBaseURL {
		if wireProto == ProtoAnthropic {
			upstreamBase = AnthropicBaseURL
		} else {
			upstreamBase = OpenAIBaseURL
		}
	}
	endpointPath := "/chat/completions"
	if wireProto == ProtoAnthropic {
		endpointPath = "/messages"
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamBase+endpointPath, bytes.NewReader(encoded))
	if err != nil {
		return nil, "", ToolPolicy{}, nil, err
	}
	session := d.identity.SessionID(req.Headers, body)
	b3, traceparent := d.identity.TraceHeaders(session)
	if wireProto != ProtoAnthropic {
		httpReq.Header.Set("Authorization", "Bearer public")
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", UserAgent(d.currentVersion(ctx)))
	httpReq.Header.Set("b3", b3)
	httpReq.Header.Set("traceparent", traceparent)
	httpReq.Header.Set("x-opencode-client", "cli")
	proj := headerFold(req.Headers, "x-opencode-project")
	if proj == "" {
		proj = ProjectID(dir)
	}
	httpReq.Header.Set("x-opencode-project", proj)
	httpReq.Header.Set("x-opencode-session", session)
	httpReq.Header.Set("x-opencode-session-id", session)
	httpReq.Header.Set("x-session-affinity", session)
	httpReq.Header.Set("x-session-id", session)
	if wireProto == ProtoAnthropic {
		httpReq.Header.Set("x-api-key", "public")
		av := headerFold(req.Headers, "anthropic-version")
		if av == "" {
			av = "2023-06-01"
		}
		httpReq.Header.Set("anthropic-version", av)
		if beta := headerFold(req.Headers, "anthropic-beta"); beta != "" {
			httpReq.Header.Set("anthropic-beta", beta)
		}
	}
	return httpReq, wireProto, policy, nil, nil
}

func (d *Driver) doNoRedirect(req *http.Request) (*http.Response, error) {
	c := *d.client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c.Do(req)
}

func annotateLimitBody(status int, raw []byte) []byte {
	if status != http.StatusTooManyRequests || !bytes.Contains(raw, []byte("FreeUsageLimitError")) {
		return raw
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return raw
	}
	target := payload
	if inner, ok := payload["error"].(map[string]any); ok {
		target = inner
	}
	msg, ok := target["message"].(string)
	if !ok || strings.Contains(msg, limitNote) {
		return raw
	}
	target["message"] = msg + limitNote
	out, err := json.Marshal(payload)
	if err != nil {
		return raw
	}
	return out
}

func cloneCleanHeaders(h http.Header) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, v := range h {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Content-Encoding") {
			continue
		}
		cp := make([]string, len(v))
		copy(cp, v)
		out[k] = cp
	}
	return out
}

func (d *Driver) ExecuteHTTP(ctx context.Context, req protocol.HTTPRequest) (protocol.HTTPResponse, error) {
	httpReq, wireProto, policy, directResp, err := d.prepareUpstream(ctx, req)
	if err != nil {
		return protocol.HTTPResponse{}, err
	}
	if directResp != nil {
		return *directResp, nil
	}
	resp, err := d.doNoRedirect(httpReq)
	if err != nil {
		return protocol.HTTPResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	headers := cloneCleanHeaders(resp.Header)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
		if err != nil {
			return protocol.HTTPResponse{}, err
		}
		return protocol.HTTPResponse{
			StatusCode: resp.StatusCode,
			Headers:    headers,
			Body:       annotateLimitBody(resp.StatusCode, raw),
		}, nil
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
	if ct == "text/event-stream" {
		collapsed, err := collapseSSEToJSON(resp.Body, wireProto, policy)
		if err != nil {
			return protocol.HTTPResponse{}, err
		}
		headers["Content-Type"] = []string{"application/json"}
		return protocol.HTTPResponse{
			StatusCode: resp.StatusCode,
			Headers:    headers,
			Body:       collapsed,
		}, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSSEBytes))
	if err != nil {
		return protocol.HTTPResponse{}, err
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil && rewriteToolNamesInEvent(obj, wireProto, policy) {
		if encoded, err := json.Marshal(obj); err == nil {
			raw = encoded
		}
	}
	return protocol.HTTPResponse{
		StatusCode: resp.StatusCode,
		Headers:    headers,
		Body:       raw,
	}, nil
}

func (d *Driver) ExecuteHTTPStream(ctx context.Context, req protocol.HTTPRequest, w protocol.StreamWriter) error {
	httpReq, wireProto, policy, directResp, err := d.prepareUpstream(ctx, req)
	if err != nil {
		return err
	}
	if directResp != nil {
		if err := w.SendHead(directResp.StatusCode, directResp.Headers); err != nil {
			return err
		}
		return w.SendChunk(directResp.Body)
	}
	resp, err := d.doNoRedirect(httpReq)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	headers := cloneCleanHeaders(resp.Header)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
		if err != nil {
			return err
		}
		if err := w.SendHead(resp.StatusCode, headers); err != nil {
			return err
		}
		return w.SendChunk(annotateLimitBody(resp.StatusCode, raw))
	}
	if err := w.SendHead(resp.StatusCode, headers); err != nil {
		return err
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
	if ct == "text/event-stream" {
		return streamAndRewrite(resp.Body, wireProto, policy, w)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSSEBytes))
	if err != nil {
		return err
	}
	return w.SendChunk(raw)
}
