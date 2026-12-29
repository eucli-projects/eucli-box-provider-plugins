package workbuddy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RoutingMode 定义 WorkBuddy 多账号池的请求调度策略。
type RoutingMode string

const (
	RoutingModeSequential RoutingMode = "sequential" // 顺序发送（逐次轮询 + 故障自动切换）
	RoutingModeRandom     RoutingMode = "random"     // 随机发送（随机分配 + 故障自动切换）
	RoutingModeFailover   RoutingMode = "failover"   // 故障自动切换（优先首选号，故障时顺位切号）
)

const (
	cooldownRateLimitDefault = 60 * time.Second
	cooldownRateLimitMin     = 10 * time.Second
	cooldownRateLimitMax     = 10 * time.Minute
	cooldownQuotaDefault     = 5 * time.Minute
	cooldownQuotaMax         = 30 * time.Minute
	cooldownServerDefault    = 30 * time.Second
	cooldownServerMax        = 5 * time.Minute
	cooldownAuthDefault      = 60 * time.Second
	maxBackoffShift          = 4
)

type failoverKind int

const (
	failoverNone failoverKind = iota
	failoverRateLimit
	failoverQuota
	failoverServer
	failoverAuth
)

var (
	quotaExhaustedRe = regexp.MustCompile(`(?i)credits?\s+exhausted|insufficient[_ ]?(?:quota|credits?|balance)|quota[_ ]?exceeded|额度已用[尽完]|额度不足|积分不足|余额不足|["']code["']\s*:\s*["']?14018(?:\D|$)`)
	rateLimitTextRe  = regexp.MustCompile(`(?i)rate[_ ]?limit|too many requests|frequency limit|超出频率限制|请求过于频繁`)
)

func parseRoutingMode(cfg map[string]any) RoutingMode {
	if cfg == nil {
		return RoutingModeSequential
	}
	switch strings.ToLower(strings.TrimSpace(strOf(cfg["accountRoutingMode"]))) {
	case string(RoutingModeRandom):
		return RoutingModeRandom
	case string(RoutingModeFailover):
		return RoutingModeFailover
	case string(RoutingModeSequential), "":
		return RoutingModeSequential
	default:
		return RoutingModeSequential
	}
}

func routingModeLabel(mode RoutingMode) string {
	switch mode {
	case RoutingModeRandom:
		return "随机发送"
	case RoutingModeFailover:
		return "故障自动切换"
	default:
		return "顺序发送"
	}
}

type accountCooldown struct {
	until    time.Time
	failures int
	reason   string
}

type accountCooldownView struct {
	Remaining time.Duration
	Reason    string
}

// accountRouter 维护每个实例的轮询游标与各账号健康冷却状态，并发安全。
type accountRouter struct {
	mu        sync.Mutex
	rrCursor  map[string]uint64
	cooldowns map[string]accountCooldown // key: instKey + "|" + accountID
	randIntn  func(int) int
}

func newAccountRouter(randIntn func(int) int) *accountRouter {
	if randIntn == nil {
		randIntn = cryptoRandIntn
	}
	return &accountRouter{
		rrCursor:  map[string]uint64{},
		cooldowns: map[string]accountCooldown{},
		randIntn:  randIntn,
	}
}

func cryptoRandIntn(n int) int {
	if n <= 1 {
		return 0
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0
	}
	return int(binary.LittleEndian.Uint64(buf[:]) % uint64(n))
}

func routerAccountKey(instKey, accountID string) string {
	return instKey + "|" + accountID
}

func (r *accountRouter) recordSuccess(instKey, accountID string) {
	r.mu.Lock()
	delete(r.cooldowns, routerAccountKey(instKey, accountID))
	r.mu.Unlock()
}

func (r *accountRouter) clearAccount(instKey, accountID string) {
	r.mu.Lock()
	delete(r.cooldowns, routerAccountKey(instKey, accountID))
	r.mu.Unlock()
}

func (r *accountRouter) clearInstance(instKey string) {
	prefix := instKey + "|"
	r.mu.Lock()
	delete(r.rrCursor, instKey)
	for k := range r.cooldowns {
		if strings.HasPrefix(k, prefix) {
			delete(r.cooldowns, k)
		}
	}
	r.mu.Unlock()
}

func (r *accountRouter) recordFailure(instKey, accountID string, kind failoverKind, retryAfter time.Duration, reason string, now time.Time) {
	if kind == failoverNone || accountID == "" {
		return
	}
	key := routerAccountKey(instKey, accountID)
	r.mu.Lock()
	defer r.mu.Unlock()

	cur := r.cooldowns[key]
	cur.failures++
	shift := min(cur.failures-1, maxBackoffShift)

	var wait time.Duration
	switch kind {
	case failoverRateLimit:
		if retryAfter > 0 {
			wait = clampDuration(retryAfter, cooldownRateLimitMin, cooldownRateLimitMax)
		} else {
			wait = min(cooldownRateLimitDefault<<shift, cooldownRateLimitMax)
		}
	case failoverQuota:
		wait = min(cooldownQuotaDefault<<shift, cooldownQuotaMax)
	case failoverServer:
		wait = min(cooldownServerDefault<<shift, cooldownServerMax)
	case failoverAuth:
		wait = cooldownAuthDefault
	}
	nextUntil := now.Add(wait)
	if nextUntil.After(cur.until) {
		cur.until = nextUntil
	}
	cur.reason = firstNonEmpty(reason, failoverReasonLabel(kind))
	r.cooldowns[key] = cur
}

func (r *accountRouter) cooldownSnapshot(instKey string, now time.Time) map[string]accountCooldownView {
	prefix := instKey + "|"
	r.mu.Lock()
	defer r.mu.Unlock()

	out := map[string]accountCooldownView{}
	for k, cd := range r.cooldowns {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		if !now.Before(cd.until) {
			delete(r.cooldowns, k)
			continue
		}
		acctID := strings.TrimPrefix(k, prefix)
		out[acctID] = accountCooldownView{
			Remaining: cd.until.Sub(now),
			Reason:    cd.reason,
		}
	}
	return out
}

// planCandidates 按模式生成本次请求的有序尝试列表：
// 1. 永远跳过已吊销/不可续期的账号（needsReauth）；
// 2. 优先从健康未冷却账号池按模式排布（顺序轮询 / 随机洗牌 / 首选主号顺位）；
// 3. 若全部非失效账号都处于冷却中，仅挑最快解冻的 1 个账号做末位探活，避免人为永久锁死。
func (r *accountRouter) planCandidates(instKey string, store *AccountStore, mode RoutingMode, now time.Time) []Account {
	if store == nil || len(store.Accounts) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	type coolingEntry struct {
		acct  Account
		until time.Time
	}
	ready := make([]Account, 0, len(store.Accounts))
	cooling := make([]coolingEntry, 0, len(store.Accounts))

	for _, acct := range store.Accounts {
		if acct.needsReauth(now) {
			continue
		}
		key := routerAccountKey(instKey, acct.ID)
		if cd, ok := r.cooldowns[key]; ok {
			if now.Before(cd.until) {
				cooling = append(cooling, coolingEntry{acct: acct, until: cd.until})
				continue
			}
			delete(r.cooldowns, key)
		}
		ready = append(ready, acct)
	}

	if len(ready) == 0 {
		if len(cooling) == 0 {
			return nil
		}
		sort.Slice(cooling, func(i, j int) bool {
			return cooling[i].until.Before(cooling[j].until)
		})
		return []Account{cooling[0].acct}
	}

	switch mode {
	case RoutingModeFailover:
		return orderFailover(ready, store.ActiveAccountID)
	case RoutingModeRandom:
		return r.orderRandom(ready)
	default:
		return r.orderSequential(instKey, ready)
	}
}

func (r *accountRouter) orderSequential(instKey string, ready []Account) []Account {
	n := len(ready)
	if n <= 1 {
		return ready
	}
	cursor := r.rrCursor[instKey]
	r.rrCursor[instKey] = cursor + 1
	start := int(cursor % uint64(n))
	ordered := make([]Account, 0, n)
	ordered = append(ordered, ready[start:]...)
	ordered = append(ordered, ready[:start]...)
	return ordered
}

func (r *accountRouter) orderRandom(ready []Account) []Account {
	n := len(ready)
	ordered := make([]Account, n)
	copy(ordered, ready)
	for i := n - 1; i > 0; i-- {
		j := r.randIntn(i + 1)
		if j < 0 || j > i {
			j = 0
		}
		ordered[i], ordered[j] = ordered[j], ordered[i]
	}
	return ordered
}

func orderFailover(ready []Account, activeID string) []Account {
	if activeID == "" || len(ready) <= 1 {
		return ready
	}
	idx := -1
	for i := range ready {
		if ready[i].ID == activeID {
			idx = i
			break
		}
	}
	if idx <= 0 {
		return ready
	}
	ordered := make([]Account, 0, len(ready))
	ordered = append(ordered, ready[idx])
	ordered = append(ordered, ready[:idx]...)
	ordered = append(ordered, ready[idx+1:]...)
	return ordered
}

func classifyUpstreamResponse(statusCode int, headers http.Header, body []byte) (failoverKind, time.Duration, string) {
	switch {
	case statusCode == http.StatusTooManyRequests:
		return failoverRateLimit, parseRetryAfterHeader(headers), "触发限流 (429)"
	case statusCode == http.StatusPaymentRequired:
		return failoverQuota, 0, "额度/积分不足 (402)"
	case statusCode >= http.StatusInternalServerError && statusCode <= 599:
		return failoverServer, 0, "上游服务异常 (" + strconv.Itoa(statusCode) + ")"
	case statusCode == http.StatusUnauthorized:
		return failoverAuth, 0, "凭据认证失效 (401)"
	case statusCode == http.StatusBadRequest || statusCode == http.StatusForbidden:
		if quotaExhaustedRe.Match(body) {
			return failoverQuota, 0, "额度/积分耗尽"
		}
		if rateLimitTextRe.Match(body) {
			return failoverRateLimit, parseRetryAfterHeader(headers), "触发频率限制"
		}
		return failoverNone, 0, ""
	default:
		return failoverNone, 0, ""
	}
}

func classifyTransportError(ctx context.Context, err error) failoverKind {
	if err == nil {
		return failoverNone
	}
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return failoverNone
	}
	return failoverServer
}

func failoverReasonLabel(kind failoverKind) string {
	switch kind {
	case failoverRateLimit:
		return "触发限流"
	case failoverQuota:
		return "额度/积分不足"
	case failoverServer:
		return "上游服务故障"
	case failoverAuth:
		return "凭据失效"
	default:
		return ""
	}
}

func parseRetryAfterHeader(headers http.Header) time.Duration {
	if headers == nil {
		return 0
	}
	raw := strings.TrimSpace(headers.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	if secs, err := strconv.ParseFloat(raw, 64); err == nil && secs > 0 {
		return time.Duration(secs * float64(time.Second))
	}
	if when, err := http.ParseTime(raw); err == nil {
		if delta := time.Until(when); delta > 0 {
			return delta
		}
	}
	return 0
}

func clampDuration(v, lo, hi time.Duration) time.Duration {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
