// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/coverage"
)

// Go template files inside a Helm chart are not read by the config detector;
// the same file outside a chart, and YAML inside the chart, still are.
func TestConfigDetectorSkipsHelmTemplates(t *testing.T) {
	dir := t.TempDir()
	bad := "server {\n    ssl_ecdh_curve prime256v1;\n}\n"
	files := map[string]string{
		"chart/Chart.yaml":                  "apiVersion: v2\nname: demo\nversion: 0.1.0\n",
		"chart/templates/_helpers.tpl":      bad,
		"chart/templates/nested/nginx.tmpl": bad,
		"chart/templates/configmap.yaml":    "data:\n  nginx.conf: |\n    ssl_ecdh_curve prime256v1;\n",
		"plain/nginx.conf.tpl":              bad,
	}
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cov := &coverage.Collector{}
	fs, err := DirWithOptions(dir, nil, Options{Languages: []string{"config"}, Coverage: cov})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range fs {
		got[f.File] = true
	}
	for _, want := range []string{"plain/nginx.conf.tpl", "chart/templates/configmap.yaml"} {
		if !got[want] {
			t.Errorf("no finding in %s; got %v", want, got)
		}
	}
	for _, skip := range []string{"chart/templates/_helpers.tpl", "chart/templates/nested/nginx.tmpl"} {
		if got[skip] {
			t.Errorf("config detector read Helm template %s", skip)
		}
	}
	listed := 0
	for _, e := range cov.Entries() {
		if e.Reason == coverage.UnsupportedFile && strings.Contains(e.Detail, "Helm chart template") {
			listed++
		}
	}
	if listed == 0 {
		t.Error("skipped Helm templates are not listed as not assessed")
	}
}
