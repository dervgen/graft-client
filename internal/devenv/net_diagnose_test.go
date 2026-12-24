package devenv

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRedactAndValidateProxyURL(t *testing.T) {
	if got := RedactProxyURL("http://alice:s3cr3t@proxy.corp.local:8080"); strings.Contains(got, "s3cr3t") || strings.Contains(got, "alice") {
		t.Fatalf("RedactProxyURL leaked credentials: %q", got)
	}
	if _, err := ValidateProxyURL("https_proxy", "http://alice:pass@proxy.corp.local:8080"); err == nil {
		t.Fatal("ValidateProxyURL must reject embedded credentials")
	}
	if _, err := ValidateProxyURL("https_proxy", "ftp://proxy.corp.local:21"); err == nil {
		t.Fatal("ValidateProxyURL must reject unsupported scheme")
	}
	got, err := ValidateProxyURL("https_proxy", "http://127.0.0.1:7890")
	if err != nil || got != "http://127.0.0.1:7890" {
		t.Fatalf("ValidateProxyURL valid proxy = (%q, %v)", got, err)
	}
}

func TestDiagnoseNetworkReachableAndPreset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	mirrors := CNMirrors()
	if !strings.Contains(mirrors.GoProxy, "goproxy.cn") || !strings.Contains(mirrors.NPMRegistry, "npmmirror.com") {
		t.Fatalf("unexpected CNMirrors preset: %+v", mirrors)
	}
	mirrors.GoProxy = srv.URL + ",direct"
	mirrors.NPMRegistry = srv.URL
	mirrors.HTTPProxy = "http://user:topsecret@127.0.0.1:7890"

	rep := DiagnoseNetwork(context.Background(), mirrors, []string{"go", "pnpm"}, srv.Client())
	if strings.Contains(rep.HTTPProxy, "topsecret") {
		t.Fatalf("DiagnoseNetwork leaked proxy secret: %q", rep.HTTPProxy)
	}
	if len(rep.Results) != 2 {
		t.Fatalf("len(Results) = %d, want 2", len(rep.Results))
	}
	for _, r := range rep.Results {
		if !r.Reachable || r.StatusCode != http.StatusOK {
			t.Fatalf("ecosystem %q expected reachable 200, got %+v", r.Ecosystem, r)
		}
	}
}

func TestDiagnoseProxySelectionAndNoProxy(t *testing.T) {
	cl := buildDiagnoseHTTPClient("http://127.0.0.1:7890", "http://127.0.0.1:7891", "localhost,.corp.internal")
	tr, ok := cl.Transport.(*http.Transport)
	if !ok || tr.Proxy == nil {
		t.Fatal("expected cloned transport with custom Proxy func")
	}
	reqHTTPS, _ := http.NewRequest(http.MethodHead, "https://api.github.com/zen", nil)
	gotProxy, err := tr.Proxy(reqHTTPS)
	if err != nil || gotProxy == nil || gotProxy.Host != "127.0.0.1:7891" {
		t.Fatalf("https proxy = (%v, %v), want 127.0.0.1:7891", gotProxy, err)
	}
	reqBypass, _ := http.NewRequest(http.MethodHead, "https://git.corp.internal/api", nil)
	gotBypass, err := tr.Proxy(reqBypass)
	if err != nil || gotBypass != nil {
		t.Fatalf("no_proxy bypass = (%v, %v), want (nil, nil)", gotBypass, err)
	}
}
