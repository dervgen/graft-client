package httpx

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestNormalizeAndValidateBasePath(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"/", ""},
		{"///", ""},
		{"gemini-dev", "/gemini-dev"},
		{"/gemini-dev/", "/gemini-dev"},
		{"  /gemini-dev/sub/// ", "/gemini-dev/sub"},
		{" /a / ", "/a"},
		{"/  /", ""},
		{"/a//b", "/a/b"},
		{"//evil.com", "//evil.com"},
	}
	for _, tc := range cases {
		if got := NormalizeBasePath(tc.in); got != tc.want {
			t.Fatalf("NormalizeBasePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	for _, ok := range []string{"", "/gemini-dev", "/a/b-c_1.0"} {
		if !IsSafeBasePath(ok) {
			t.Fatalf("expected IsSafeBasePath(%q) = true", ok)
		}
	}
	for _, bad := range []string{"//evil.com", "gemini-dev", "/a?b", "/a#b", "/a/../b", "/a\\b", "/a\"b", "/a b"} {
		if IsSafeBasePath(bad) {
			t.Fatalf("expected IsSafeBasePath(%q) = false", bad)
		}
	}
}

func TestBasePathPrefixes(t *testing.T) {
	if got := BasePathPrefixes(""); !reflect.DeepEqual(got, []string{""}) {
		t.Fatalf("BasePathPrefixes(\"\") = %v", got)
	}
	if got := BasePathPrefixes("/gemini-dev"); !reflect.DeepEqual(got, []string{"", "/gemini-dev"}) {
		t.Fatalf("BasePathPrefixes(\"/gemini-dev\") = %v", got)
	}
}

func TestWriteErrorEnvelopes(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteErrorJSON(rec, http.StatusConflict, "", "busy")
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing security headers: %v", rec.Header())
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["code"] != "conflict" || body["error"] != "conflict" || body["message"] != "busy" {
		t.Fatalf("unexpected WriteErrorJSON body: %v", body)
	}

	recMsg := httptest.NewRecorder()
	WriteMessageErrorJSON(recMsg, http.StatusNotFound, "", "missing ws")
	body = nil
	if err := json.Unmarshal(recMsg.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["code"] != "not_found" || body["error"] != "missing ws" || body["message"] != "missing ws" {
		t.Fatalf("unexpected WriteMessageErrorJSON body: %v", body)
	}
}
