package codec

import "testing"

func TestEncodeDecodeVerifiedVectors(t *testing.T) {
	// Ground-truth vectors captured directly from live webvpn.hfut.edu.cn responses.
	cases := []struct {
		host string
		want string
	}{
		{
			host: "172.31.243.207",
			want: "77726476706e69737468656265737421a1a013d2746126022a5bc7fec802",
		},
		{
			host: "cas.hfut.edu.cn",
			want: "77726476706e69737468656265737421f3f652d22f367d44300d8db9d6562d",
		},
	}

	for _, tc := range cases {
		got := EncodeHost(tc.host)
		if got != tc.want {
			t.Fatalf("EncodeHost(%q) = %q, want %q", tc.host, got, tc.want)
		}
		dec, err := DecodeHost(got)
		if err != nil {
			t.Fatalf("DecodeHost(%q) error: %v", got, err)
		}
		if dec != tc.host {
			t.Fatalf("DecodeHost(%q) = %q, want %q", got, dec, tc.host)
		}
	}
}

func TestMultiBlockHostRoundTrip(t *testing.T) {
	// > 32 bytes (spans 3 AES-128 blocks) to verify multi-block CFB-128 feedback chaining.
	longHost := "gpustack-cluster-01.internal.hfut.edu.cn"
	enc := EncodeHost(longHost)
	dec, err := DecodeHost(enc)
	if err != nil {
		t.Fatalf("DecodeHost failed: %v", err)
	}
	if dec != longHost {
		t.Fatalf("roundtrip mismatch: got %q, want %q", dec, longHost)
	}
}

func TestBuildTargetMapping(t *testing.T) {
	m, err := BuildTargetMapping("", "http://172.31.243.207/v1")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	gotURL := m.MapRequestURL("/v1/chat/completions", "")
	wantURL := "https://webvpn.hfut.edu.cn/http/77726476706e69737468656265737421a1a013d2746126022a5bc7fec802/v1/chat/completions"
	if gotURL != wantURL {
		t.Fatalf("MapRequestURL = %q, want %q", gotURL, wantURL)
	}

	mPort, err := BuildTargetMapping("https://webvpn.hfut.edu.cn/", "http://172.31.243.207:8000/v1/")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	gotPortURL := mPort.MapRequestURL("/v1/models", "limit=10")
	wantPortURL := "https://webvpn.hfut.edu.cn/http-8000/77726476706e69737468656265737421a1a013d2746126022a5bc7fec802/v1/models?limit=10"
	if gotPortURL != wantPortURL {
		t.Fatalf("MapRequestURL custom port = %q, want %q", gotPortURL, wantPortURL)
	}
}
