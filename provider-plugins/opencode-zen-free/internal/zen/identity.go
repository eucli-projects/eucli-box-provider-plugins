package zen

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	versionEvery   = 6 * time.Hour
	keepSessions   = 1000
)

var (
	releaseVersionRe = regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,6}$`)
	realSessionIDRe  = regexp.MustCompile(`^ses_[0-9a-f]{9}([0-9a-f]{3})[0-9A-Za-z]{14}$`)
	gitdirLineRe     = regexp.MustCompile(`(?m)^gitdir:\s*(.+)$`)
	gitRemoteBlockRe = regexp.MustCompile(`(?m)^\s*\[remote\s+"([^"]+)"\]([^[]*)`)
	gitURLRe         = regexp.MustCompile(`(?m)^\s*url\s*=\s*(.+)$`)
	scpRemoteRe      = regexp.MustCompile(`^([^@/:]+@)?([^/:]+):(.+)$`)
)

func UserAgent(version string) string {
	if strings.TrimSpace(version) == "" {
		version = DefaultOpenCodeV
	}
	return "opencode/latest/" + version + "/cli"
}

func isNewerOrEqual(a, b string) bool {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	if len(pa) != 3 || len(pb) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		xa, err1 := strconv.Atoi(pa[i])
		xb, err2 := strconv.Atoi(pb[i])
		if err1 != nil || err2 != nil {
			return false
		}
		if xa != xb {
			return xa > xb
		}
	}
	return true
}

func fetchLatestVersion(ctx context.Context, client *http.Client, endpoint string, current string, timeout time.Duration) string {
	if timeout <= 0 {
		timeout = defaultVersionProbeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?current="+url.QueryEscape(current), nil)
	if err != nil {
		return ""
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	var payload struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return ""
	}
	v := strings.TrimSpace(payload.Version)
	if releaseVersionRe.MatchString(v) && isNewerOrEqual(v, DefaultOpenCodeV) {
		return v
	}
	return ""
}

type repoInfo struct {
	Root   string
	Remote string
}

func remotePath(value string) string {
	input := strings.TrimSpace(value)
	if input == "" {
		return ""
	}
	joinParts := func(host, name string) string {
		p := strings.TrimLeft(name, "/")
		p = strings.TrimSuffix(p, "/")
		p = strings.TrimSuffix(p, ".git")
		p = strings.TrimRight(p, "/")
		if host != "" && p != "" {
			return strings.ToLower(host) + "/" + p
		}
		return ""
	}
	if strings.Contains(input, "://") {
		u, err := url.Parse(input)
		if err != nil || strings.EqualFold(u.Scheme, "file") {
			return ""
		}
		return joinParts(u.Hostname(), u.Path)
	}
	if m := scpRemoteRe.FindStringSubmatch(input); len(m) == 4 {
		return joinParts(m[2], m[3])
	}
	return ""
}

func resolveGitCommonDir(dir, dotGit string, info os.FileInfo) (string, bool) {
	if info.IsDir() {
		return dotGit, true
	}
	raw, err := os.ReadFile(dotGit)
	if err != nil {
		return "", false
	}
	m := gitdirLineRe.FindSubmatch(raw)
	if len(m) < 2 {
		return "", false
	}
	own := strings.TrimSpace(string(m[1]))
	if !filepath.IsAbs(own) {
		own = filepath.Join(dir, own)
	}
	cdir, err := os.ReadFile(filepath.Join(own, "commondir"))
	if err != nil {
		return own, true
	}
	rel := strings.TrimSpace(string(cdir))
	if rel == "" {
		return own, true
	}
	if filepath.IsAbs(rel) {
		return rel, true
	}
	return filepath.Join(own, rel), true
}

func extractGitRemoteURL(configPath string) string {
	cfgBytes, err := os.ReadFile(configPath)
	if err != nil {
		return ""
	}
	var firstURL, originURL string
	for _, m := range gitRemoteBlockRe.FindAllStringSubmatch(string(cfgBytes), -1) {
		if len(m) < 3 {
			continue
		}
		um := gitURLRe.FindStringSubmatch(m[2])
		if len(um) < 2 {
			continue
		}
		u := strings.TrimSpace(um[1])
		if firstURL == "" {
			firstURL = u
		}
		if m[1] == "origin" {
			originURL = u
			break
		}
	}
	if originURL != "" {
		return originURL
	}
	return firstURL
}

func findRepository(directory string) *repoInfo {
	dir := directory
	for {
		dotGit := filepath.Join(dir, ".git")
		info, err := os.Stat(dotGit)
		if err == nil {
			common, ok := resolveGitCommonDir(dir, dotGit, info)
			if !ok {
				return &repoInfo{Root: dir}
			}
			remote := remotePath(extractGitRemoteURL(filepath.Join(common, "config")))
			return &repoInfo{Root: dir, Remote: remote}
		}
		up := filepath.Dir(dir)
		if up == dir {
			return nil
		}
		dir = up
	}
}

func localDirectory(directory string) string {
	dir := strings.TrimSpace(directory)
	if strings.HasPrefix(dir, "~/") || dir == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			dir = filepath.Join(home, strings.TrimPrefix(dir, "~"))
		}
	}
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		return resolved
	}
	return dir
}

func ProjectID(directory string) string {
	local := localDirectory(directory)
	if repo := findRepository(local); repo != nil {
		if repo.Remote != "" {
			sum := sha1.Sum([]byte("git-remote:" + repo.Remote))
			return hex.EncodeToString(sum[:])
		}
		sum := sha1.Sum([]byte("directory:" + repo.Root))
		return hex.EncodeToString(sum[:])
	}
	sum := sha1.Sum([]byte("directory:" + local))
	return hex.EncodeToString(sum[:])
}

func opencodeTempDir() string {
	base := os.TempDir()
	if resolved, err := filepath.EvalSymlinks(base); err == nil {
		base = resolved
	}
	return filepath.Join(base, "opencode")
}

func platformNodeName() string {
	switch runtime.GOOS {
	case "windows":
		return "win32"
	default:
		return runtime.GOOS
	}
}

type identityTracker struct {
	mu          sync.Mutex
	lastStamp   int64
	counter     int64
	sessions    map[string]string
	sessionKeys []string
	traces      map[string]string
	traceKeys   []string
}

func newIdentityTracker() *identityTracker {
	return &identityTracker{
		sessions: map[string]string{},
		traces:   map[string]string{},
	}
}

func (t *identityTracker) opencodeID(prefix string, descending bool) string {
	nowMs := time.Now().UnixMilli()
	t.mu.Lock()
	if nowMs != t.lastStamp {
		t.lastStamp = nowMs
		t.counter = 0
	}
	t.counter++
	c := t.counter
	t.mu.Unlock()

	current := (uint64(nowMs) << 12) + uint64(c)
	if descending {
		current = ^current
	}
	current &= 0xffffffffffff

	var rnd [14]byte
	_, _ = rand.Read(rnd[:])
	var tail strings.Builder
	tail.Grow(14)
	for _, b := range rnd {
		tail.WriteByte(base62Alphabet[int(b)%len(base62Alphabet)])
	}
	return fmt.Sprintf("%s_%012x%s", prefix, current, tail.String())
}

func RealSessionID(value string) bool {
	m := realSessionIDRe.FindStringSubmatch(value)
	if len(m) < 2 {
		return false
	}
	n, err := strconv.ParseInt(m[1], 16, 64)
	if err != nil {
		return false
	}
	return (0xfff - n) < 16
}

func headerFold(headers map[string]string, name string) string {
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func firstUserMessageSignal(body map[string]any) string {
	rawMsgs := body["messages"]
	if rawMsgs == nil {
		rawMsgs = body["input"]
	}
	if s, ok := rawMsgs.(string); ok {
		return s
	}
	msgs, ok := rawMsgs.([]any)
	if !ok {
		return ""
	}
	for _, item := range msgs {
		m, ok := item.(map[string]any)
		if !ok || m["role"] != "user" {
			continue
		}
		if b, err := json.Marshal(m["content"]); err == nil && len(b) > 0 && string(b) != "null" {
			return string(b)
		}
	}
	return ""
}

func (t *identityTracker) SessionID(headers map[string]string, body map[string]any) string {
	signal := ""
	for _, name := range []string{"x-opencode-session", "x-opencode-session-id", "x-session-affinity", "x-session-id", "conversation-id"} {
		if v := headerFold(headers, name); v != "" {
			signal = v
			break
		}
	}
	if signal == "" {
		if meta, ok := body["metadata"].(map[string]any); ok {
			if s, ok := meta["session_id"].(string); ok {
				signal = strings.TrimSpace(s)
			}
		}
	}
	if RealSessionID(signal) {
		return signal
	}
	if signal == "" {
		signal = firstUserMessageSignal(body)
		if signal == "" {
			return t.opencodeID("ses", true)
		}
	}
	sum := sha256.Sum256([]byte("ses\x00" + signal))
	key := hex.EncodeToString(sum[:])

	t.mu.Lock()
	defer t.mu.Unlock()
	if existing, ok := t.sessions[key]; ok {
		return existing
	}
	if len(t.sessionKeys) >= keepSessions {
		oldest := t.sessionKeys[0]
		t.sessionKeys = t.sessionKeys[1:]
		delete(t.sessions, oldest)
	}
	t.mu.Unlock()
	fresh := t.opencodeID("ses", true)
	t.mu.Lock()
	if existing, ok := t.sessions[key]; ok {
		return existing
	}
	t.sessions[key] = fresh
	t.sessionKeys = append(t.sessionKeys, key)
	return fresh
}

func randomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func (t *identityTracker) TraceHeaders(session string) (b3 string, traceparent string) {
	t.mu.Lock()
	trace, ok := t.traces[session]
	if !ok {
		trace = randomHex(16)
		if len(t.traceKeys) >= keepSessions {
			oldest := t.traceKeys[0]
			t.traceKeys = t.traceKeys[1:]
			delete(t.traces, oldest)
		}
		t.traces[session] = trace
		t.traceKeys = append(t.traceKeys, session)
	}
	t.mu.Unlock()
	span := randomHex(8)
	parent := randomHex(8)
	return fmt.Sprintf("%s-%s-1-%s", trace, span, parent), fmt.Sprintf("00-%s-%s-01", trace, span)
}
