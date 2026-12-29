package openai

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	jwtClockSkewSeconds = 5
	maxMetadataBytes    = 2 * 1024 * 1024
)

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	RevocationEndpoint    string `json:"revocation_endpoint,omitempty"`
	JWKSURI               string `json:"jwks_uri"`
}

type oidcIdentity struct {
	Subject string
	Name    string
	Email   string
}

type jwkDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func sameOrigin(rawA, rawB string) bool {
	a, errA := url.Parse(rawA)
	b, errB := url.Parse(rawB)
	if errA != nil || errB != nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func (d *Driver) discoverOIDC(ctx context.Context) (oidcDiscovery, error) {
	d.oidcMu.Lock()
	if d.discovery != nil {
		cached := *d.discovery
		d.oidcMu.Unlock()
		return cached, nil
	}
	d.oidcMu.Unlock()

	reqCtx, cancel := context.WithTimeout(ctx, d.controlAPITimeout)
	defer cancel()
	discoveryURL := strings.TrimRight(d.issuerURL, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return oidcDiscovery{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return oidcDiscovery{}, fmt.Errorf("无法获取 OpenAI OIDC 配置: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
	if err != nil {
		return oidcDiscovery{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return oidcDiscovery{}, fmt.Errorf("OpenAI OIDC 配置响应异常 (HTTP %d)", resp.StatusCode)
	}
	var doc oidcDiscovery
	if err := json.Unmarshal(raw, &doc); err != nil {
		return oidcDiscovery{}, fmt.Errorf("OpenAI OIDC 配置解析失败: %w", err)
	}
	expectedIssuer := strings.TrimRight(d.issuerURL, "/")
	if strings.TrimRight(doc.Issuer, "/") != expectedIssuer {
		return oidcDiscovery{}, fmt.Errorf("OpenAI OIDC issuer 校验失败: %q", doc.Issuer)
	}
	for _, endpoint := range []string{doc.AuthorizationEndpoint, doc.TokenEndpoint, doc.JWKSURI} {
		if endpoint == "" || !sameOrigin(endpoint, expectedIssuer) {
			return oidcDiscovery{}, fmt.Errorf("OpenAI OIDC 端点来源异常: %q", endpoint)
		}
	}
	if doc.RevocationEndpoint != "" && !sameOrigin(doc.RevocationEndpoint, expectedIssuer) {
		return oidcDiscovery{}, fmt.Errorf("OpenAI OIDC 注销端点来源异常: %q", doc.RevocationEndpoint)
	}

	d.oidcMu.Lock()
	d.discovery = &doc
	d.oidcMu.Unlock()
	return doc, nil
}

func (d *Driver) fetchJWKS(ctx context.Context, jwksURI string) (map[string]*rsa.PublicKey, error) {
	reqCtx, cancel := context.WithTimeout(ctx, d.jwksTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("获取 OpenAI JWKS 公钥失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OpenAI JWKS 响应异常 (HTTP %d)", resp.StatusCode)
	}
	var doc jwkDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("解析 OpenAI JWKS 失败: %w", err)
	}
	keys := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		pub, ok := parseRSAPublicKey(k)
		if !ok {
			continue
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("OpenAI JWKS 未返回可用 RSA 公钥")
	}
	d.oidcMu.Lock()
	d.jwksKeys = keys
	d.oidcMu.Unlock()
	return keys, nil
}

func parseRSAPublicKey(k jwkKey) (*rsa.PublicKey, bool) {
	if !strings.EqualFold(k.Kty, "RSA") || strings.TrimSpace(k.N) == "" || strings.TrimSpace(k.E) == "" {
		return nil, false
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil || len(nBytes) == 0 {
		return nil, false
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil || len(eBytes) == 0 {
		return nil, false
	}
	eVal := new(big.Int).SetBytes(eBytes)
	if !eVal.IsInt64() || eVal.Int64() <= 1 {
		return nil, false
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: int(eVal.Int64()),
	}, true
}

func (d *Driver) resolveRSAKey(ctx context.Context, jwksURI string, kid string) (*rsa.PublicKey, error) {
	d.oidcMu.Lock()
	keys := d.jwksKeys
	d.oidcMu.Unlock()
	if pub := pickRSAKey(keys, kid); pub != nil {
		return pub, nil
	}
	refreshed, err := d.fetchJWKS(ctx, jwksURI)
	if err != nil {
		return nil, err
	}
	if pub := pickRSAKey(refreshed, kid); pub != nil {
		return pub, nil
	}
	return nil, fmt.Errorf("未找到匹配的 JWKS 验签公钥 (kid=%q)", kid)
}

func pickRSAKey(keys map[string]*rsa.PublicKey, kid string) *rsa.PublicKey {
	if len(keys) == 0 {
		return nil
	}
	if kid != "" {
		return keys[kid]
	}
	if len(keys) == 1 {
		for _, pub := range keys {
			return pub
		}
	}
	return nil
}

func (d *Driver) verifyIDToken(ctx context.Context, idToken string, expectedClientID string, expectedNonce string, now time.Time) (oidcIdentity, error) {
	parts := strings.Split(strings.TrimSpace(idToken), ".")
	if len(parts) != 3 {
		return oidcIdentity{}, fmt.Errorf("id_token 格式无效")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return oidcIdentity{}, fmt.Errorf("id_token header 解码失败: %w", err)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return oidcIdentity{}, fmt.Errorf("id_token header 解析失败: %w", err)
	}
	if header.Alg != "RS256" {
		return oidcIdentity{}, fmt.Errorf("不支持的 id_token 签名算法: %q", header.Alg)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return oidcIdentity{}, fmt.Errorf("id_token 签名解码失败: %w", err)
	}
	disc, err := d.discoverOIDC(ctx)
	if err != nil {
		return oidcIdentity{}, err
	}
	pubKey, err := d.resolveRSAKey(ctx, disc.JWKSURI, header.Kid)
	if err != nil {
		return oidcIdentity{}, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		return oidcIdentity{}, fmt.Errorf("id_token RS256 验签失败: %w", err)
	}
	return parseAndValidateIDClaims(parts[1], disc.Issuer, expectedClientID, expectedNonce, now)
}

func parseAndValidateIDClaims(payloadSeg string, expectedIssuer string, expectedClientID string, expectedNonce string, now time.Time) (oidcIdentity, error) {
	payloadBytes, err := base64.RawURLEncoding.DecodeString(payloadSeg)
	if err != nil {
		return oidcIdentity{}, fmt.Errorf("id_token payload 解码失败: %w", err)
	}
	var claims struct {
		Iss   string          `json:"iss"`
		Sub   string          `json:"sub"`
		Aud   json.RawMessage `json:"aud"`
		Azp   string          `json:"azp"`
		Nonce string          `json:"nonce"`
		Exp   float64         `json:"exp"`
		Iat   float64         `json:"iat"`
		Name  string          `json:"name"`
		Email string          `json:"email"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return oidcIdentity{}, fmt.Errorf("id_token payload 解析失败: %w", err)
	}
	if strings.TrimRight(claims.Iss, "/") != strings.TrimRight(expectedIssuer, "/") {
		return oidcIdentity{}, fmt.Errorf("id_token issuer 不匹配")
	}
	if strings.TrimSpace(claims.Sub) == "" {
		return oidcIdentity{}, fmt.Errorf("id_token 缺少 sub")
	}
	if err := validateAudience(claims.Aud, claims.Azp, expectedClientID); err != nil {
		return oidcIdentity{}, err
	}
	if expectedNonce != "" && claims.Nonce != expectedNonce {
		return oidcIdentity{}, fmt.Errorf("id_token nonce 校验失败")
	}
	nowSec := now.Unix()
	if claims.Exp <= 0 || int64(claims.Exp)+jwtClockSkewSeconds < nowSec {
		return oidcIdentity{}, fmt.Errorf("id_token 已过期")
	}
	if claims.Iat <= 0 || int64(claims.Iat)-jwtClockSkewSeconds > nowSec {
		return oidcIdentity{}, fmt.Errorf("id_token 签发时间无效")
	}
	return oidcIdentity{
		Subject: strings.TrimSpace(claims.Sub),
		Name:    strings.TrimSpace(claims.Name),
		Email:   strings.TrimSpace(claims.Email),
	}, nil
}

func validateAudience(rawAud json.RawMessage, azp string, expectedClientID string) error {
	var single string
	if json.Unmarshal(rawAud, &single) == nil {
		if single != expectedClientID {
			return fmt.Errorf("id_token audience 不匹配")
		}
		if azp != "" && azp != expectedClientID {
			return fmt.Errorf("id_token azp 不匹配")
		}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(rawAud, &multi); err != nil || len(multi) == 0 {
		return fmt.Errorf("id_token audience 格式无效")
	}
	found := false
	for _, a := range multi {
		if a == expectedClientID {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("id_token audience 不包含目标客户端")
	}
	if (len(multi) > 1 || azp != "") && azp != expectedClientID {
		return fmt.Errorf("id_token azp 不匹配")
	}
	return nil
}
