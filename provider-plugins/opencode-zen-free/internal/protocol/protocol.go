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

type AuthResult struct {
	Status          string `json:"status,omitempty"`
	AuthSessionID   string `json:"authSessionId,omitempty"`
	MethodID        string `json:"methodId,omitempty"`
	VerificationURL string `json:"verificationUrl,omitempty"`
	UserCode        string `json:"userCode,omitempty"`
	Instructions    string `json:"instructions,omitempty"`
	Authenticated   bool   `json:"authenticated,omitempty"`
	AccountLabel    string `json:"accountLabel,omitempty"`
	ExpiresAt       string `json:"expiresAt,omitempty"`
	NeedsReauth     bool   `json:"needsReauth,omitempty"`
	Message         string `json:"message,omitempty"`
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
	AuthLogout(ctx context.Context, inst InstanceContext) error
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

	var cancelMu sync.Mutex
	cancels := map[string]context.CancelFunc{}
	registerCancel := func(reqID string, cancel context.CancelFunc) {
		if reqID == "" {
			return
		}
		cancelMu.Lock()
		cancels[reqID] = cancel
		cancelMu.Unlock()
	}
	unregisterCancel := func(reqID string) {
		if reqID == "" {
			return
		}
		cancelMu.Lock()
		delete(cancels, reqID)
		cancelMu.Unlock()
	}
	triggerCancel := func(reqID string) {
		cancelMu.Lock()
		cancel := cancels[reqID]
		cancelMu.Unlock()
		if cancel != nil {
			cancel()
		}
	}
	cancelAll := func() {
		cancelMu.Lock()
		list := make([]context.CancelFunc, 0, len(cancels))
		for _, c := range cancels {
			list = append(list, c)
		}
		cancelMu.Unlock()
		for _, c := range list {
			c()
		}
	}

	for {
		var msg Message
		if err := dec.Decode(&msg); err != nil {
			cancelAll()
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("read message: %w", err)
		}
		switch msg.Type {
		case MessagePing:
			if err := send(Message{Type: MessagePong, Sequence: msg.Sequence}); err != nil {
				cancelAll()
				return err
			}
		case MessageStop:
			cancelAll()
			return nil
		case MessageCancel:
			triggerCancel(strings.TrimSpace(msg.RequestID))
		case MessageListModels, MessageHTTPRequest, MessageAuthStart, MessageAuthPoll, MessageAuthStatus, MessageAuthLogout:
			reqMsg := msg
			ctx := context.Background()
			var cancel context.CancelFunc
			if reqMsg.TimeoutMs > 0 {
				ctx, cancel = context.WithTimeout(ctx, time.Duration(reqMsg.TimeoutMs)*time.Millisecond)
			} else {
				ctx, cancel = context.WithCancel(ctx)
			}
			reqID := strings.TrimSpace(reqMsg.RequestID)
			registerCancel(reqID, cancel)
			go func() {
				defer func() {
					unregisterCancel(reqID)
					cancel()
				}()
				dispatch(ctx, opts.Driver, reqMsg, send)
			}()
		}
	}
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
		res, err := driver.AuthStart(ctx, inst, strings.TrimSpace(msg.MethodID), msg.AuthInput)
		if err != nil {
			_ = send(Message{Type: MessageAuthResult, RequestID: msg.RequestID, Status: StatusError, Error: err.Error()})
			return
		}
		_ = send(Message{Type: MessageAuthResult, RequestID: msg.RequestID, Status: StatusSuccess, Auth: &res})
	case MessageAuthPoll:
		res, err := driver.AuthPoll(ctx, inst, strings.TrimSpace(msg.AuthSessionID))
		if err != nil {
			_ = send(Message{Type: MessageAuthResult, RequestID: msg.RequestID, Status: StatusError, Error: err.Error()})
			return
		}
		_ = send(Message{Type: MessageAuthResult, RequestID: msg.RequestID, Status: StatusSuccess, Auth: &res})
	case MessageAuthStatus:
		res, err := driver.AuthStatus(ctx, inst)
		if err != nil {
			_ = send(Message{Type: MessageAuthResult, RequestID: msg.RequestID, Status: StatusError, Error: err.Error()})
			return
		}
		_ = send(Message{Type: MessageAuthResult, RequestID: msg.RequestID, Status: StatusSuccess, Auth: &res})
	case MessageAuthLogout:
		if err := driver.AuthLogout(ctx, inst); err != nil {
			_ = send(Message{Type: MessageAuthResult, RequestID: msg.RequestID, Status: StatusError, Error: err.Error()})
			return
		}
		_ = send(Message{Type: MessageAuthResult, RequestID: msg.RequestID, Status: StatusSuccess, Auth: &AuthResult{Authenticated: false}})
	case MessageHTTPRequest:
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
