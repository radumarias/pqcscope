// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// ClairicModelID is the Workers AI model id.
const ClairicModelID = "@cf/cloudflare/clairic"

// Clairic calls Cloudflare Workers AI's Clairic typed-extraction model
// (https://developers.cloudflare.com/workers-ai/models/clairic/, preview,
// AS-IS terms; $0.10 per million input tokens, no output-token charge,
// billed once per pass). Log or source snippets leave the machine.
type Clairic struct {
	AccountID string
	Token     string // never logged or included in errors
	// BaseURL defaults to https://api.cloudflare.com/client/v4; tests point
	// it at a local fake server.
	BaseURL string
	Client  *http.Client
}

// ClairicFromEnv builds a Clairic backend from CLOUDFLARE_ACCOUNT_ID and
// CLOUDFLARE_API_TOKEN (CLOUDFLARE_AUTH_TOKEN is accepted as an alias).
// PQCSCOPE_CLAIRIC_BASE_URL overrides the API base URL.
func ClairicFromEnv() (*Clairic, error) {
	c := &Clairic{
		AccountID: os.Getenv("CLOUDFLARE_ACCOUNT_ID"),
		Token:     firstEnv("CLOUDFLARE_API_TOKEN", "CLOUDFLARE_AUTH_TOKEN"),
		BaseURL:   os.Getenv("PQCSCOPE_CLAIRIC_BASE_URL"),
	}
	if c.AccountID == "" || c.Token == "" {
		return nil, errors.New("clairic backend needs CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN in the environment")
	}
	return c, nil
}

// ID implements Backend.
func (c *Clairic) ID() string { return ClairicModelID }

// Extract implements Backend.
func (c *Clairic) Extract(ctx context.Context, req Request) (Response, error) {
	base := strings.TrimRight(c.BaseURL, "/")
	if base == "" {
		base = "https://api.cloudflare.com/client/v4"
	}
	url := fmt.Sprintf("%s/accounts/%s/ai/run/%s", base, c.AccountID, ClairicModelID)
	body := struct {
		Model  string               `json:"model"`
		State  string               `json:"state"`
		Fields map[string]FieldSpec `json:"fields"`
	}{"clairic", req.State, req.Fields}
	raw, err := postJSON(ctx, c.Client, url, c.Token, body)
	if err != nil {
		return Response{}, fmt.Errorf("clairic: %w", err)
	}
	// The REST API wraps results as {"result": {...}, "success": true}.
	var env struct {
		Result  *Response `json:"result"`
		Success *bool     `json:"success"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return Response{}, fmt.Errorf("clairic: decode response: %w", err)
	}
	if env.Success != nil && !*env.Success {
		var msgs []string
		for _, e := range env.Errors {
			msgs = append(msgs, e.Message)
		}
		return Response{}, fmt.Errorf("clairic: API error: %s", strings.Join(msgs, "; "))
	}
	if env.Result != nil {
		return *env.Result, nil
	}
	var resp Response
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Response{}, fmt.Errorf("clairic: decode response: %w", err)
	}
	return resp, nil
}

// OpenAICompat adapts any OpenAI-compatible chat-completions endpoint (a
// local model server such as llama.cpp, vLLM or Ollama, or a hosted one) to
// the typed-extraction contract by asking for the same JSON answer shape.
// Spans are verified by callers exactly as for Clairic.
type OpenAICompat struct {
	BaseURL string // e.g. http://127.0.0.1:8080/v1
	Model   string
	APIKey  string // optional; never logged
	Client  *http.Client
}

// OpenAICompatFromEnv reads PQCSCOPE_LLM_BASE_URL, PQCSCOPE_LLM_MODEL and
// the optional PQCSCOPE_LLM_API_KEY.
func OpenAICompatFromEnv() (*OpenAICompat, error) {
	o := &OpenAICompat{
		BaseURL: os.Getenv("PQCSCOPE_LLM_BASE_URL"),
		Model:   os.Getenv("PQCSCOPE_LLM_MODEL"),
		APIKey:  os.Getenv("PQCSCOPE_LLM_API_KEY"),
	}
	if o.BaseURL == "" || o.Model == "" {
		return nil, errors.New("openai-compatible backend needs PQCSCOPE_LLM_BASE_URL and PQCSCOPE_LLM_MODEL in the environment")
	}
	return o, nil
}

// ID implements Backend.
func (o *OpenAICompat) ID() string { return "openai-compat:" + o.Model }

const openAISystem = `You are a typed extraction engine. Read "state" and answer every field in "fields".
Reply with only a JSON object: {"answers": {"<field>": {"type": "...", "value": ..., "span": [start, end], "spans": [[start, end], ...], "confidence": 0..1}}}.
Text values must be copied verbatim from state; span/spans are character offsets of the copied text in state. Use null when absent.`

// Extract implements Backend.
func (o *OpenAICompat) Extract(ctx context.Context, req Request) (Response, error) {
	user, _ := json.Marshal(req)
	body := map[string]any{
		"model":           o.Model,
		"temperature":     0,
		"response_format": map[string]string{"type": "json_object"},
		"messages": []map[string]string{
			{"role": "system", "content": openAISystem},
			{"role": "user", "content": string(user)},
		},
	}
	raw, err := postJSON(ctx, o.Client, strings.TrimRight(o.BaseURL, "/")+"/chat/completions", o.APIKey, body)
	if err != nil {
		return Response{}, fmt.Errorf("openai-compat: %w", err)
	}
	var cc struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &cc); err != nil || len(cc.Choices) == 0 {
		return Response{}, fmt.Errorf("openai-compat: unexpected response")
	}
	var resp Response
	if err := json.Unmarshal([]byte(cc.Choices[0].Message.Content), &resp); err != nil {
		return Response{}, fmt.Errorf("openai-compat: model did not return JSON answers: %w", err)
	}
	resp.Model = o.ID()
	resp.Usage = Usage{InputTokens: cc.Usage.PromptTokens, OutputTokens: cc.Usage.CompletionTokens, Passes: 1}
	return resp, nil
}

func postJSON(ctx context.Context, client *http.Client, url, token string, body any) ([]byte, error) {
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	buf, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode/100 != 2 {
		snippet := string(raw)
		if len(snippet) > 300 {
			snippet = snippet[:300]
		}
		return nil, fmt.Errorf("HTTP %d: %s", res.StatusCode, snippet)
	}
	return raw, nil
}

func firstEnv(names ...string) string {
	for _, n := range names {
		if v := os.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}

// FromName builds a backend by name from the environment: "clairic" or
// "openai" (OpenAI-compatible, e.g. a local model server).
func FromName(name string) (Backend, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "clairic":
		return ClairicFromEnv()
	case "openai", "openai-compat", "local":
		return OpenAICompatFromEnv()
	}
	return nil, fmt.Errorf("unknown model backend %q (want clairic or openai)", name)
}
