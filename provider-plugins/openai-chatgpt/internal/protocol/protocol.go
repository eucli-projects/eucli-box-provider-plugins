package protocol

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

const ProtocolVersion = 1

const (
	MessageHello        = "hello"
	MessageReady        = "ready"
	MessagePing         = "ping"
	MessagePong         = "pong"
	MessageStop         = "stop"
	MessageCancel       = "cancel"
	MessageListModels   = "list_models"
	MessageModelsResult = "models_result"
	MessageHTTPRequest  = "http_request"
	MessageHTTPResponse = "http_response"
	MessageHTTPHead     = "http_head"
	MessageHTTPChunk    = "http_chunk"
	MessageHTTPEnd      = "http_end"
	MessageAuthStart    = "auth_start"
	MessageAuthPoll     = "auth_poll"
	MessageAuthStatus   = "auth_status"
	MessageAuthSelect   = "auth_select"
	MessageAuthLogout   = "auth_logout"
	MessageAuthResult   = "auth_result"
	MessageEvent        = "event"
)

const (
	StatusSuccess = "success"
	StatusError   = "error"
)

type ModelEntry struct {
	ID                     string `json:"id"`
	Name                   string `json:"name,omitempty"`
	Protocol               string `json:"protocol,omitempty"`
	SupportsReasoning      bool   `json:"supportsReasoning,omitempty"`
	DefaultReasoningEffort string `json:"defaultReasoningEffort,omitempty"`
}

type AuthAccount struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Email       string `json:"email,omitempty"`
	MethodID    string `json:"methodId,omitempty"`
	Active      bool   `json:"active,omitempty"`
	ExpiresAt   string `json:"expiresAt,omitempty"`
	NeedsReauth bool   `json:"needsReauth,omitempty"`
	Message     string `json:"message,omitempty"`
}

type AuthResult struct {
	Status          string        `json:"status,omitempty"`
	AuthSessionID   string        `json:"authSessionId,omitempty"`
	MethodID        string        `json:"methodId,omitempty"`
	VerificationURL string        `json:"verificationUrl,omitempty"`
	UserCode        string        `json:"userCode,omitempty"`
	Instructions    string        `json:"instructions,omitempty"`
	Authenticated   bool          `json:"authenticated,omitempty"`
	AccountLabel    string        `json:"accountLabel,omitempty"`
	ExpiresAt       string        `json:"expiresAt,omitempty"`
	NeedsReauth     bool          `json:"needsReauth,omitempty"`
	Message         string        `json:"message,omitempty"`
	ActiveAccountID string        `json:"activeAccountId,omitempty"`
	Accounts        []AuthAccount `json:"accounts,omitempty"`
}

type Message struct {
	ProtocolVersion int                 `json:"protocolVersion"`
	Type            string              `json:"type"`
	RequestID       string              `json:"requestId,omitempty"`
	Sequence        uint64              `json:"sequence,omitempty"`
	PluginID        string              `json:"pluginId,omitempty"`
	HostVersion     string              `json:"hostVersion,omitempty"`
	DataDirectory   string              `json:"dataDirectory,omitempty"`
	DefaultConfig   map[string]any      `json:"defaultConfig,omitempty"`
	Protocols       []string            `json:"protocols,omitempty"`
	InstanceID      string              `json:"instanceId,omitempty"`
	InstanceDataDir string              `json:"instanceDataDir,omitempty"`
	InstanceConfig  map[string]any      `json:"instanceConfig,omitempty"`
	TimeoutMs       int64               `json:"timeoutMs,omitempty"`
	ModelID         string              `json:"modelId,omitempty"`
	Protocol        string              `json:"protocol,omitempty"`
	Stream          bool                `json:"stream,omitempty"`
	Method          string              `json:"method,omitempty"`
	Path            string              `json:"path,omitempty"`
	Headers         map[string]string   `json:"headers,omitempty"`
	BodyBase64      string              `json:"bodyBase64,omitempty"`
	StatusCode      int                 `json:"statusCode,omitempty"`
	ResponseHeaders map[string][]string `json:"responseHeaders,omitempty"`
	DataBase64      string              `json:"dataBase64,omitempty"`
	Status          string              `json:"status,omitempty"`
	Error           string              `json:"error,omitempty"`
	Models          []ModelEntry        `json:"models,omitempty"`
	MethodID        string              `json:"methodId,omitempty"`
	AuthSessionID   string              `json:"authSessionId,omitempty"`
	AccountID       string              `json:"accountId,omitempty"`
	AuthInput       map[string]any      `json:"authInput,omitempty"`
	Auth            *AuthResult         `json:"auth,omitempty"`
	Event           string              `json:"event,omitempty"`
	Payload         map[string]any      `json:"payload,omitempty"`
}

type InstanceContext struct {
	InstanceID      string
	InstanceDataDir string
	InstanceConfig  map[string]any
}

type HTTPRequest struct {
	Instance InstanceContext
	ModelID  string
	Protocol string
	Stream   bool
	Method   string
	Path     string
	Headers  map[string]string
	Body     []byte
}

type HTTPResponse struct {
	StatusCode int
	Headers    map[string][]string
	Body       []byte
}

type StreamWriter interface {
	SendHead(statusCode int, headers map[string][]string) error
	SendChunk(data []byte) error
}

type Driver interface {
	Configure(dataDir string, defaultConfig map[string]any)
	ListModels(ctx context.Context, inst InstanceContext) ([]ModelEntry, error)
	ExecuteHTTP(ctx context.Context, req HTTPRequest) (HTTPResponse, error)
	ExecuteHTTPStream(ctx context.Context, req HTTPRequest, w StreamWriter) error
	AuthStart(ctx context.Context, inst InstanceContext, methodID string, input map[string]any) (AuthResult, error)
	AuthPoll(ctx context.Context, inst InstanceContext, authSessionID string) (AuthResult, error)
	AuthStatus(ctx context.Context, inst InstanceContext) (AuthResult, error)
	AuthSelect(ctx context.Context, inst InstanceContext, accountID string) (AuthResult, error)
	AuthLogout(ctx context.Context, inst InstanceContext, accountID string) (AuthResult, error)
	Close()
}

type ServeOptions struct {
	PluginID  string
	Protocols []string
	Driver    Driver
}

func Serve(opts ServeOptions) error {
	return ServeStreams(os.Stdin, os.Stdout, opts)
}

func ServeStreams(in io.Reader, out io.Writer, opts ServeOptions) error {
	if opts.Driver == nil {
		return fmt.Errorf("provider driver is required")
	}
	pluginID := strings.TrimSpace(opts.PluginID)
	if pluginID == "" {
		return fmt.Errorf("plugin id is required")
	}
	defer opts.Driver.Close()

	dec := json.NewDecoder(in)
	dec.UseNumber()
	enc := json.NewEncoder(out)
	var writeMu sync.Mutex
	send := func(msg Message) error {
		msg.ProtocolVersion = ProtocolVersion
		writeMu.Lock()
		defer writeMu.Unlock()
		return enc.Encode(msg)
	}

	var hello Message
	if err := dec.Decode(&hello); err != nil {
		return fmt.Errorf("read hello: %w", err)
	}
	if hello.ProtocolVersion != ProtocolVersion || hello.Type != MessageHello {
		return fmt.Errorf("invalid hello message: type=%q version=%d", hello.Type, hello.ProtocolVersion)
	}
	if strings.TrimSpace(hello.PluginID) != "" && strings.TrimSpace(hello.PluginID) != pluginID {
		return fmt.Errorf("plugin id mismatch: host=%q plugin=%q", hello.PluginID, pluginID)
	}
	opts.Driver.Configure(strings.TrimSpace(hello.DataDirectory), hello.DefaultConfig)
	if err := send(Message{Type: MessageReady, PluginID: pluginID, Protocols: opts.Protocols}); err != nil {
		return fmt.Errorf("write ready: %w", err)
	}

	cancels := newCancelRegistry()
	defer cancels.cancelAll()

	for {
		var msg Message
		if err := dec.Decode(&msg); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("read message: %w", err)
		}
		if stop, err := handleControlMessage(msg, send, cancels, opts.Driver); err != nil || stop {
			return err
		}
	}
}

type cancelRegistry struct {
	mu    sync.Mutex
	items map[string]context.CancelFunc
}

func newCancelRegistry() *cancelRegistry {
	return &cancelRegistry{items: map[string]context.CancelFunc{}}
}

func (r *cancelRegistry) register(reqID string, cancel context.CancelFunc) {
	if reqID == "" {
		return
	}
	r.mu.Lock()
	r.items[reqID] = cancel
	r.mu.Unlock()
}

func (r *cancelRegistry) unregister(reqID string) {
	if reqID == "" {
		return
	}
	r.mu.Lock()
	delete(r.items, reqID)
	r.mu.Unlock()
}

func (r *cancelRegistry) trigger(reqID string) {
	r.mu.Lock()
	cancel := r.items[reqID]
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (r *cancelRegistry) cancelAll() {
	r.mu.Lock()
	list := make([]context.CancelFunc, 0, len(r.items))
	for _, c := range r.items {
		list = append(list, c)
	}
	r.mu.Unlock()
	for _, c := range list {
		c()
	}
}

func handleControlMessage(msg Message, send func(Message) error, cancels *cancelRegistry, driver Driver) (bool, error) {
	switch msg.Type {
	case MessagePing:
		return false, send(Message{Type: MessagePong, Sequence: msg.Sequence})
	case MessageStop:
		return true, nil
	case MessageCancel:
		cancels.trigger(strings.TrimSpace(msg.RequestID))
		return false, nil
	case MessageListModels, MessageHTTPRequest, MessageAuthStart, MessageAuthPoll, MessageAuthStatus, MessageAuthSelect, MessageAuthLogout:
		reqMsg := msg
		ctx := context.Background()
		var cancel context.CancelFunc
		if reqMsg.TimeoutMs > 0 {
			ctx, cancel = context.WithTimeout(ctx, time.Duration(reqMsg.TimeoutMs)*time.Millisecond)
		} else {
			ctx, cancel = context.WithCancel(ctx)
		}
		reqID := strings.TrimSpace(reqMsg.RequestID)
		cancels.register(reqID, cancel)
		go func() {
			defer func() {
				cancels.unregister(reqID)
				cancel()
			}()
			dispatch(ctx, driver, reqMsg, send)
		}()
	}
	return false, nil
}

func dispatch(ctx context.Context, driver Driver, msg Message, send func(Message) error) {
	inst := InstanceContext{
		InstanceID:      strings.TrimSpace(msg.InstanceID),
		InstanceDataDir: strings.TrimSpace(msg.InstanceDataDir),
		InstanceConfig:  msg.InstanceConfig,
	}
	switch msg.Type {
	case MessageListModels:
		models, err := driver.ListModels(ctx, inst)
		if err != nil {
			_ = send(Message{Type: MessageModelsResult, RequestID: msg.RequestID, Status: StatusError, Error: err.Error()})
			return
		}
		_ = send(Message{Type: MessageModelsResult, RequestID: msg.RequestID, Status: StatusSuccess, Models: models})
	case MessageAuthStart:
		sendAuthReply(msg.RequestID, send, func() (AuthResult, error) {
			return driver.AuthStart(ctx, inst, strings.TrimSpace(msg.MethodID), msg.AuthInput)
		})
	case MessageAuthPoll:
		sendAuthReply(msg.RequestID, send, func() (AuthResult, error) {
			return driver.AuthPoll(ctx, inst, strings.TrimSpace(msg.AuthSessionID))
		})
	case MessageAuthStatus:
		sendAuthReply(msg.RequestID, send, func() (AuthResult, error) {
			return driver.AuthStatus(ctx, inst)
		})
	case MessageAuthSelect:
		sendAuthReply(msg.RequestID, send, func() (AuthResult, error) {
			return driver.AuthSelect(ctx, inst, strings.TrimSpace(msg.AccountID))
		})
	case MessageAuthLogout:
		sendAuthReply(msg.RequestID, send, func() (AuthResult, error) {
			return driver.AuthLogout(ctx, inst, strings.TrimSpace(msg.AccountID))
		})
	case MessageHTTPRequest:
		dispatchHTTP(ctx, driver, inst, msg, send)
	}
}

func sendAuthReply(requestID string, send func(Message) error, fn func() (AuthResult, error)) {
	res, err := fn()
	if err != nil {
		_ = send(Message{Type: MessageAuthResult, RequestID: requestID, Status: StatusError, Error: err.Error()})
		return
	}
	_ = send(Message{Type: MessageAuthResult, RequestID: requestID, Status: StatusSuccess, Auth: &res})
}

func dispatchHTTP(ctx context.Context, driver Driver, inst InstanceContext, msg Message, send func(Message) error) {
	var body []byte
	if msg.BodyBase64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(msg.BodyBase64)
		if err != nil {
			if msg.Stream {
				_ = send(Message{Type: MessageHTTPEnd, RequestID: msg.RequestID, Status: StatusError, Error: "invalid bodyBase64: " + err.Error()})
			} else {
				_ = send(Message{Type: MessageHTTPResponse, RequestID: msg.RequestID, Status: StatusError, Error: "invalid bodyBase64: " + err.Error()})
			}
			return
		}
		body = decoded
	}
	req := HTTPRequest{
		Instance: inst,
		ModelID:  strings.TrimSpace(msg.ModelID),
		Protocol: strings.TrimSpace(msg.Protocol),
		Stream:   msg.Stream,
		Method:   strings.TrimSpace(msg.Method),
		Path:     strings.TrimSpace(msg.Path),
		Headers:  msg.Headers,
		Body:     body,
	}
	if !req.Stream {
		resp, err := driver.ExecuteHTTP(ctx, req)
		if err != nil {
			_ = send(Message{Type: MessageHTTPResponse, RequestID: msg.RequestID, Status: StatusError, Error: err.Error()})
			return
		}
		_ = send(Message{
			Type:            MessageHTTPResponse,
			RequestID:       msg.RequestID,
			Status:          StatusSuccess,
			StatusCode:      resp.StatusCode,
			ResponseHeaders: resp.Headers,
			BodyBase64:      base64.StdEncoding.EncodeToString(resp.Body),
		})
		return
	}
	sw := &channelStreamWriter{requestID: msg.RequestID, send: send}
	if err := driver.ExecuteHTTPStream(ctx, req, sw); err != nil {
		_ = send(Message{Type: MessageHTTPEnd, RequestID: msg.RequestID, Status: StatusError, Error: err.Error()})
		return
	}
	_ = send(Message{Type: MessageHTTPEnd, RequestID: msg.RequestID, Status: StatusSuccess})
}

type channelStreamWriter struct {
	requestID string
	headSent  bool
	send      func(Message) error
}

func (w *channelStreamWriter) SendHead(statusCode int, headers map[string][]string) error {
	if w.headSent {
		return nil
	}
	w.headSent = true
	return w.send(Message{
		Type:            MessageHTTPHead,
		RequestID:       w.requestID,
		StatusCode:      statusCode,
		ResponseHeaders: headers,
	})
}

func (w *channelStreamWriter) SendChunk(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	return w.send(Message{
		Type:       MessageHTTPChunk,
		RequestID:  w.requestID,
		DataBase64: base64.StdEncoding.EncodeToString(data),
	})
}
