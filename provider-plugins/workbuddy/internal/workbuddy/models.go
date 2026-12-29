package workbuddy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"eucli-box-provider-plugins/provider-plugins/workbuddy/internal/protocol"
)

type discoveredModel struct {
	ID            string
	Name          string
	Protocol      string
	Free          bool
	Efforts       []string
	DefaultEffort string
}

type configModelItem struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	SupportsReasoning bool   `json:"supportsReasoning"`
	OnlyReasoning     bool   `json:"onlyReasoning"`
	Credits           any    `json:"credits"`
	Reasoning         *struct {
		SupportedEfforts   []string `json:"supportedEfforts"`
		Effort             string   `json:"effort"`
		DefaultEffort      string   `json:"defaultEffort"`
		CanDisableThinking *bool    `json:"canDisableThinking"`
	} `json:"reasoning"`
}

type modelPromotion struct {
	Kind     string   `json:"kind"`
	Enabled  *bool    `json:"enabled"`
	ModelIDs []string `json:"modelIds"`
	Schedule *struct {
		ValidFrom  string `json:"validFrom"`
		ValidUntil string `json:"validUntil"`
		Daily      []any  `json:"daily"`
	} `json:"schedule"`
	Discount *struct {
		DiscountedCredits string   `json:"discountedCredits"`
		Factor            *float64 `json:"factor"`
	} `json:"discount"`
}

func remoteConfigAllowedForKey(key string) bool {
	return strings.HasPrefix(key, "ck_") || strings.HasPrefix(key, "pt_")
}

func parseCredits(raw any) (float64, bool) {
	if raw == nil {
		return 0, false
	}
	s := strings.ToLower(strings.TrimSpace(fmt.Sprint(raw)))
	if s == "" {
		return 0, false
	}
	s = strings.TrimSuffix(s, "credits")
	s = strings.TrimSuffix(s, "credit")
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "x")
	s = strings.TrimSuffix(s, "x")
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 {
		return 0, false
	}
	return n, true
}

func promotionRunning(p modelPromotion, now time.Time) bool {
	if p.Enabled != nil && !*p.Enabled {
		return false
	}
	if p.Schedule != nil {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(p.Schedule.ValidFrom)); err == nil && now.Before(t) {
			return false
		}
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(p.Schedule.ValidUntil)); err == nil && !now.Before(t) {
			return false
		}
	}
	return true
}

func isModelFree(item configModelItem, promotions []modelPromotion, now time.Time) bool {
	base, hasBase := parseCredits(item.Credits)
	var mine []modelPromotion
	for _, p := range promotions {
		if p.Kind != "discount" || !promotionRunning(p, now) {
			continue
		}
		for _, mid := range p.ModelIDs {
			if mid == item.ID {
				mine = append(mine, p)
				break
			}
		}
	}
	// 仅夜间/时段免费的优惠不视为全天免费模型
	for _, p := range mine {
		if p.Schedule != nil && len(p.Schedule.Daily) > 0 {
			return false
		}
	}
	minRate := math.Inf(1)
	hasDiscount := false
	for _, p := range mine {
		if p.Discount == nil {
			continue
		}
		if r, ok := parseCredits(p.Discount.DiscountedCredits); ok {
			if r < minRate {
				minRate = r
				hasDiscount = true
			}
			continue
		}
		if p.Discount.Factor != nil && hasBase && *p.Discount.Factor >= 0 {
			r := base * (*p.Discount.Factor)
			if r < minRate {
				minRate = r
				hasDiscount = true
			}
		}
	}
	if hasDiscount {
		return minRate == 0
	}
	return hasBase && base == 0
}

func extractEfforts(item configModelItem, site Site) ([]string, string) {
	var efforts []string
	if item.Reasoning != nil && len(item.Reasoning.SupportedEfforts) > 0 {
		efforts = append(efforts, item.Reasoning.SupportedEfforts...)
		if site.NativeMessages(item.ID) && !containsString(efforts, "max") {
			efforts = append(efforts, "max")
		}
	} else if item.SupportsReasoning {
		efforts = []string{"low", "high", "max"}
		if item.Reasoning != nil && item.Reasoning.Effort != "" && !containsString(efforts, item.Reasoning.Effort) {
			efforts = append(efforts, item.Reasoning.Effort)
		}
	}
	if len(efforts) == 0 {
		return nil, ""
	}
	def := ""
	if item.Reasoning != nil {
		cand := firstNonEmpty(item.Reasoning.DefaultEffort, item.Reasoning.Effort)
		if cand != "" && containsString(efforts, cand) {
			def = cand
		}
	}
	return efforts, def
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

type remoteConfigData struct {
	Models          []configModelItem `json:"models"`
	ModelPromotions []modelPromotion  `json:"modelPromotions"`
	Agents          []struct {
		Name   string   `json:"name"`
		Models []string `json:"models"`
	} `json:"agents"`
}

func (d *Driver) fetchRemoteConfig(ctx context.Context, site Site, acct *Account) (*remoteConfigData, error) {
	reqCtx, cancel := context.WithTimeout(ctx, d.modelConfigTimeout)
	defer cancel()
	endpoint := site.EndpointFor(acct)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint+"/v3/config", nil)
	if err != nil {
		return nil, err
	}
	signHeaders(site, acct, req.Header)
	req.Header.Set("Accept", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	var env struct {
		Code any              `json:"code"`
		Msg  string           `json:"msg"`
		Data remoteConfigData `json:"data"`
	}
	_ = json.Unmarshal(raw, &env)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s config HTTP %d", site.Name, resp.StatusCode)
	}
	if code := parseCodeInt(env.Code); code != 0 {
		return nil, fmt.Errorf("%s config error: %s (%d)", site.Name, env.Msg, code)
	}
	return &env.Data, nil
}

func (d *Driver) fetchEnterpriseCustomModels(ctx context.Context, site Site, acct *Account) []configModelItem {
	entID := strings.TrimSpace(acct.EnterpriseID)
	if entID == "" {
		return nil
	}
	entCtx, entCancel := context.WithTimeout(ctx, d.enterpriseModelsTimeout)
	defer entCancel()
	entURL := site.EndpointFor(acct) + "/console/enterprises/" + url.PathEscape(entID) + "/config/models"
	entReq, err := http.NewRequestWithContext(entCtx, http.MethodGet, entURL, nil)
	if err != nil {
		return nil
	}
	signHeaders(site, acct, entReq.Header)
	entReq.Header.Set("Accept", "application/json")
	entResp, err := d.client.Do(entReq)
	if err != nil {
		return nil
	}
	defer func() { _ = entResp.Body.Close() }()
	if entResp.StatusCode < 200 || entResp.StatusCode >= 300 {
		return nil
	}
	entRaw, err := io.ReadAll(io.LimitReader(entResp.Body, 2*1024*1024))
	if err != nil {
		return nil
	}
	var entEnv struct {
		Code any               `json:"code"`
		Data []configModelItem `json:"data"`
	}
	if json.Unmarshal(entRaw, &entEnv) != nil || parseCodeInt(entEnv.Code) != 0 {
		return nil
	}
	return entEnv.Data
}

func buildDiscoveredModel(site Site, id string, item *configModelItem, promotions []modelPromotion, now time.Time) discoveredModel {
	proto := "openai"
	if site.NativeMessages(id) {
		proto = "anthropic_latest"
	}
	entry := discoveredModel{ID: id, Name: id, Protocol: proto}
	if item != nil {
		entry.Name = firstNonEmpty(item.Name, id)
		entry.Free = isModelFree(*item, promotions, now)
		entry.Efforts, entry.DefaultEffort = extractEfforts(*item, site)
	}
	return entry
}

func assembleLiveModels(site Site, cfg *remoteConfigData, enterpriseModels []configModelItem, now time.Time) []discoveredModel {
	byID := make(map[string]configModelItem, len(cfg.Models))
	for _, m := range cfg.Models {
		if strings.TrimSpace(m.ID) != "" {
			byID[m.ID] = m
		}
	}
	seen := map[string]bool{}
	var out []discoveredModel
	addModel := func(id string, item *configModelItem) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, buildDiscoveredModel(site, id, item, cfg.ModelPromotions, now))
	}

	hasCLI := false
	for _, agent := range cfg.Agents {
		if agent.Name != "cli" {
			continue
		}
		hasCLI = true
		for _, mid := range agent.Models {
			if item, ok := byID[mid]; ok {
				addModel(mid, &item)
			} else {
				addModel(mid, nil)
			}
		}
	}
	if hasCLI {
		appendCustomModels(cfg.Models, addModel)
	}
	appendCustomModels(enterpriseModels, addModel)

	if !hasCLI {
		base := builtinModelsForSite(site)
		if len(out) == 0 {
			return base
		}
		out = append(base, out...)
	}
	disambiguateModelNames(out)
	return out
}

func appendCustomModels(items []configModelItem, add func(string, *configModelItem)) {
	for i := range items {
		if strings.HasPrefix(items[i].ID, "custom:") {
			add(items[i].ID, &items[i])
		}
	}
}

func canFetchRemoteConfig(acct *Account) bool {
	return acct != nil && (acct.Source != "key" || remoteConfigAllowedForKey(acct.Access))
}

func (d *Driver) fetchLiveModels(ctx context.Context, site Site, acct *Account) ([]discoveredModel, error) {
	if !canFetchRemoteConfig(acct) {
		return builtinModelsForSite(site), nil
	}
	cfg, err := d.fetchRemoteConfig(ctx, site, acct)
	if err != nil {
		return nil, err
	}
	enterpriseModels := d.fetchEnterpriseCustomModels(ctx, site, acct)
	return assembleLiveModels(site, cfg, enterpriseModels, time.Now()), nil
}

func builtinModelsForSite(site Site) []discoveredModel {
	out := make([]discoveredModel, 0, len(site.Models))
	for _, m := range site.Models {
		proto := "openai"
		if site.NativeMessages(m.ID) {
			proto = "anthropic_latest"
		}
		def := ""
		if len(m.Efforts) > 0 {
			if containsString(m.Efforts, "high") {
				def = "high"
			} else {
				def = m.Efforts[0]
			}
		}
		out = append(out, discoveredModel{
			ID:            m.ID,
			Name:          m.Name,
			Protocol:      proto,
			Efforts:       m.Efforts,
			DefaultEffort: def,
		})
	}
	return out
}

func disambiguateModelNames(models []discoveredModel) {
	groups := map[string][]int{}
	for i, m := range models {
		groups[m.Name] = append(groups[m.Name], i)
	}
	for name, idxs := range groups {
		if len(idxs) < 2 {
			continue
		}
		baseIdx := idxs[0]
		for _, cand := range idxs {
			allMatch := true
			for _, other := range idxs {
				if other != cand && !strings.HasPrefix(models[other].ID, models[cand].ID+"-") {
					allMatch = false
					break
				}
			}
			if allMatch {
				baseIdx = cand
				break
			}
		}
		baseID := models[baseIdx].ID
		for _, idx := range idxs {
			if idx == baseIdx {
				continue
			}
			rest := ""
			if strings.HasPrefix(models[idx].ID, baseID+"-") {
				rest = strings.ToUpper(strings.TrimPrefix(models[idx].ID, baseID+"-"))
			}
			if rest == "" {
				rest = models[idx].ID
			}
			models[idx].Name = fmt.Sprintf("%s (%s)", name, rest)
		}
	}
}

func toProtocolModels(list []discoveredModel, freeOnly bool) []protocol.ModelEntry {
	entries := make([]protocol.ModelEntry, 0, len(list))
	for _, m := range list {
		if freeOnly && !m.Free {
			continue
		}
		entries = append(entries, protocol.ModelEntry{
			ID:                     m.ID,
			Name:                   m.Name,
			Protocol:               m.Protocol,
			SupportsReasoning:      len(m.Efforts) > 0,
			DefaultReasoningEffort: m.DefaultEffort,
		})
	}
	return entries
}
