package codec

import (
	"bytes"
	"context"
	"crypto/aes"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

const DefaultWebVPNOrigin = "https://webvpn.hfut.edu.cn"

var wrdKeyIV = []byte("wrdvpnisthebest!")

// EncodeHost encodes an intranet IP or hostname into Wengine WebVPN's hex segment
// using 128-bit segment AES-128-CFB with Key = IV = "wrdvpnisthebest!".
func EncodeHost(host string) string {
	host = strings.TrimSpace(host)
	block, err := aes.NewCipher(wrdKeyIV)
	if err != nil {
		panic(err)
	}
	plain := []byte(host)
	cipherBytes := make([]byte, len(plain))
	prev := append([]byte(nil), wrdKeyIV...)
	ks := make([]byte, aes.BlockSize)

	for off := 0; off < len(plain); off += aes.BlockSize {
		block.Encrypt(ks, prev)
		n := min(aes.BlockSize, len(plain)-off)
		for i := 0; i < n; i++ {
			cipherBytes[off+i] = plain[off+i] ^ ks[i]
		}
		copy(prev, cipherBytes[off:off+n])
	}
	return hex.EncodeToString(wrdKeyIV) + hex.EncodeToString(cipherBytes)
}

// DecodeHost reverses EncodeHost to recover the original intranet IP or hostname.
func DecodeHost(encoded string) (string, error) {
	encoded = strings.TrimSpace(encoded)
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("invalid hex: %w", err)
	}
	if len(raw) <= aes.BlockSize {
		return "", errors.New("encoded host too short")
	}
	iv := raw[:aes.BlockSize]
	cipherBytes := raw[aes.BlockSize:]
	block, err := aes.NewCipher(wrdKeyIV)
	if err != nil {
		return "", err
	}
	plain := make([]byte, len(cipherBytes))
	prev := append([]byte(nil), iv...)
	ks := make([]byte, aes.BlockSize)

	for off := 0; off < len(cipherBytes); off += aes.BlockSize {
		block.Encrypt(ks, prev)
		n := min(aes.BlockSize, len(cipherBytes)-off)
		for i := 0; i < n; i++ {
			plain[off+i] = cipherBytes[off+i] ^ ks[i]
		}
		copy(prev, cipherBytes[off:off+n])
	}
	if !bytes.Equal(iv, wrdKeyIV) {
		// Still valid CFB decryption with embedded IV, returned as-is.
	}
	return string(plain), nil
}

// TargetMapping holds precomputed WebVPN routing metadata for an intranet OpenAI endpoint.
type TargetMapping struct {
	WebVPNOrigin   string // e.g. https://webvpn.hfut.edu.cn (or https://120.209.180.217 when IPv4 pinned)
	WebVPNHost     string // original hostname for TLS SNI & HTTP Host header, e.g. webvpn.hfut.edu.cn
	TargetOrigin   string // e.g. http://172.31.243.207
	TargetBasePath string // e.g. /v1
	TargetHost     string // e.g. 172.31.243.207
	EncodedPrefix  string // e.g. https://webvpn.hfut.edu.cn/http/777264...802
}

// BuildTargetMapping parses an intranet base URL (such as http://172.31.243.207/v1)
// and computes its Wengine WebVPN mapped prefix.
func BuildTargetMapping(webvpnOrigin, targetRawURL string) (*TargetMapping, error) {
	webvpnOrigin = strings.TrimRight(strings.TrimSpace(webvpnOrigin), "/")
	if webvpnOrigin == "" {
		webvpnOrigin = DefaultWebVPNOrigin
	}
	wvURL, err := url.Parse(webvpnOrigin)
	if err != nil || (wvURL.Scheme != "https" && wvURL.Scheme != "http") || wvURL.Host == "" {
		return nil, fmt.Errorf("invalid webvpn origin %q", webvpnOrigin)
	}

	u, err := url.Parse(strings.TrimSpace(targetRawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid target URL %q", targetRawURL)
	}

	host := u.Hostname()
	port := u.Port()
	protoSeg := u.Scheme
	if port != "" {
		isDefault := (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443")
		if !isDefault {
			protoSeg = fmt.Sprintf("%s-%s", u.Scheme, port)
		}
	}

	basePath := strings.TrimRight(u.Path, "/")
	if basePath == "" {
		basePath = "/v1"
	}

	encHost := EncodeHost(host)
	return &TargetMapping{
		WebVPNOrigin:   webvpnOrigin,
		WebVPNHost:     wvURL.Hostname(),
		TargetOrigin:   fmt.Sprintf("%s://%s", u.Scheme, u.Host),
		TargetBasePath: basePath,
		TargetHost:     host,
		EncodedPrefix:  fmt.Sprintf("%s/%s/%s", webvpnOrigin, protoSeg, encHost),
	}, nil
}

// PinWebVPNIPv4 resolves WebVPNHost to an IPv4 address so outbound connections (including via
// SOCKS5 proxies without Happy Eyeballs) avoid hanging on unreachable CERNET2 IPv6 AAAA records,
// while preserving WebVPNHost for strict TLS SNI certificate verification and HTTP Host headers.
func (m *TargetMapping) PinWebVPNIPv4() {
	if m.WebVPNHost == "" || net.ParseIP(m.WebVPNHost) != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", m.WebVPNHost)
	if err != nil || len(ips) == 0 {
		return
	}
	ipv4 := ips[0].String()
	wvURL, err := url.Parse(m.WebVPNOrigin)
	if err != nil {
		return
	}
	oldOrigin := m.WebVPNOrigin
	if port := wvURL.Port(); port != "" {
		wvURL.Host = net.JoinHostPort(ipv4, port)
	} else {
		wvURL.Host = ipv4
	}
	m.WebVPNOrigin = strings.TrimRight(wvURL.String(), "/")
	m.EncodedPrefix = m.WebVPNOrigin + strings.TrimPrefix(m.EncodedPrefix, oldOrigin)
}

// MapRequestURL maps a local incoming path & rawQuery (e.g. /v1/chat/completions)
// onto the upstream WebVPN URL.
func (m *TargetMapping) MapRequestURL(reqPath, rawQuery string) string {
	if !strings.HasPrefix(reqPath, "/") {
		reqPath = "/" + reqPath
	}
	full := m.EncodedPrefix + reqPath
	if rawQuery != "" {
		full += "?" + rawQuery
	}
	return full
}
