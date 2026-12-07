// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVerifySpanRuneAndByteOffsets(t *testing.T) {
	state := "café uses RC4-MD5 today"
	// rune offsets: "é" is one rune, two bytes
	if bs, be, err := VerifySpan(state, []int{10, 17}, "RC4-MD5"); err != nil || state[bs:be] != "RC4-MD5" {
		t.Fatalf("rune span: %v", err)
	}
	if _, _, err := VerifySpan(state, []int{11, 18}, "RC4-MD5"); err != nil {
		t.Fatalf("byte span: %v", err)
	}
	for _, bad := range [][]int{{0, 7}, {5, 3}, {-1, 2}, {10}, {10, 999}} {
		if _, _, err := VerifySpan(state, bad, "RC4-MD5"); err == nil {
			t.Errorf("span %v accepted", bad)
		}
	}
}

func TestClairicRequestAndEnvelope(t *testing.T) {
	var gotPath, gotAuth string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		json.Unmarshal(raw, &gotBody)
		io.WriteString(w, `{"success":true,"errors":[],"result":{"model":"clairic-27b","answers":{"v":{"type":"text","value":"RC4","span":[0,3],"confidence":0.9,"p_null":0.01}},"usage":{"input_tokens":42,"passes":1}}}`)
	}))
	defer srv.Close()
	c := &Clairic{AccountID: "acct123", Token: "secret-token-value", BaseURL: srv.URL, Client: srv.Client()}
	resp, err := c.Extract(t.Context(), Request{State: "RC4 here", Fields: map[string]FieldSpec{"v": {Type: "text"}}})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/accounts/acct123/ai/run/@cf/cloudflare/clairic" || gotAuth != "Bearer secret-token-value" {
		t.Fatalf("path=%s", gotPath)
	}
	if gotBody["model"] != "clairic" || gotBody["state"] != "RC4 here" {
		t.Fatalf("body: %v", gotBody)
	}
	if v, ok := resp.Answers["v"].Text(); !ok || v != "RC4" || resp.Usage.InputTokens != 42 || resp.Model != "clairic-27b" {
		t.Fatalf("resp: %+v", resp)
	}
}

func TestClairicErrorsNeverLeakToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		io.WriteString(w, `{"success":false,"errors":[{"message":"Authentication error"}]}`)
	}))
	defer srv.Close()
	c := &Clairic{AccountID: "a", Token: "secret-token-value", BaseURL: srv.URL, Client: srv.Client()}
	_, err := c.Extract(t.Context(), Request{State: "x", Fields: map[string]FieldSpec{"v": {Type: "text"}}})
	if err == nil || strings.Contains(err.Error(), "secret-token-value") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err: %v", err)
	}
}

func TestFromEnvRequiresCredentials(t *testing.T) {
	t.Setenv("CLOUDFLARE_ACCOUNT_ID", "")
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	t.Setenv("CLOUDFLARE_AUTH_TOKEN", "")
	if _, err := FromName("clairic"); err == nil {
		t.Fatal("clairic without credentials must fail")
	}
	t.Setenv("PQCSCOPE_LLM_BASE_URL", "")
	if _, err := FromName("openai"); err == nil {
		t.Fatal("openai without base URL must fail")
	}
	if _, err := FromName("bogus"); err == nil {
		t.Fatal("unknown backend must fail")
	}
}

func TestOpenAICompat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		content := `{"answers":{"v":{"type":"text","value":"RC4","span":[0,3],"confidence":0.8}}}`
		json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"content": content}}},
			"usage":   map[string]any{"prompt_tokens": 12, "completion_tokens": 5},
		})
	}))
	defer srv.Close()
	o := &OpenAICompat{BaseURL: srv.URL + "/v1", Model: "local-test", Client: srv.Client()}
	resp, err := o.Extract(t.Context(), Request{State: "RC4", Fields: map[string]FieldSpec{"v": {Type: "text"}}})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := resp.Answers["v"].Text(); v != "RC4" || resp.Model != "openai-compat:local-test" || resp.Usage.InputTokens != 12 {
		t.Fatalf("resp: %+v", resp)
	}
}
