// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"strings"
	"testing"
)

func TestCargoDepsForms(t *testing.T) {
	src := `[dependencies]
a = "1"
b = { version = "2", features = ["x"], default-features = false }
c.version = "3"
c.features = ["y"]
renamed = { package = "iroh", version = "1.1.0" }
ws = { workspace = true, features = ["z"] }

[dependencies.d]
version = "4"
features = ["w"]
default_features = false

[target.'cfg(target_arch = "wasm32")'.dev-dependencies]
e = { version = "5", features = [
    "v",
] }

[workspace.dependencies]
f = "6"
`
	deps := cargoDeps(src)
	by := map[string]cargoDep{}
	for _, d := range deps {
		by[d.Key] = d
	}
	if len(deps) != 8 {
		t.Fatalf("want 8 dependencies, got %d: %+v", len(deps), deps)
	}
	if d := by["b"]; d.Version != "2" || !d.DefaultOff || !d.hasFeature("x") || d.Line != 3 {
		t.Errorf("inline table: %+v", d)
	}
	if d := by["c"]; d.Version != "3" || !d.hasFeature("y") || d.Line != 4 {
		t.Errorf("dotted keys: %+v", d)
	}
	if d := by["renamed"]; d.Package != "iroh" {
		t.Errorf("package rename: %+v", d)
	}
	if d := by["ws"]; !d.Workspace || !d.hasFeature("z") {
		t.Errorf("workspace: %+v", d)
	}
	if d := by["d"]; d.Line != 9 || !d.DefaultOff || !d.hasFeature("w") || d.Version != "4" {
		t.Errorf("[dependencies.d]: %+v", d)
	}
	if d := by["e"]; d.Section != "dev-dependencies" || !strings.Contains(d.Target, "wasm32") || !d.hasFeature("v") || d.Line != 15 {
		t.Errorf("target table: %+v", d)
	}
	if d := by["f"]; d.Section != "dependencies" || d.Version != "6" {
		t.Errorf("workspace.dependencies: %+v", d)
	}
}

// Fix 2: syncoxiders' iroh with tls-ring under a wasm target cfg, in a
// multi-line features array, plus the default-features iroh on native.
func TestCargoFeaturesSyncoxidersFixture(t *testing.T) {
	name, src := loadFixture(t, "rust", "syncoxiders", "p2p-transfer", "Cargo.toml")
	fs := AnalyzeCargo(name, src)
	if len(fs) != 2 {
		t.Fatalf("want 2 findings (default iroh and wasm tls-ring iroh), got %d: %+v", len(fs), fs)
	}
	wasm := oneAt(t, fs, 18, "rust-cargo-tls-backend")
	if wasm.Severity != "high" || wasm.Library != "iroh" || wasm.Verdict != "broken" || wasm.Category != "quantum-vulnerable" {
		t.Errorf("wasm iroh: %+v", wasm)
	}
	contains(t, "wasm message", wasm.Message,
		`Feature "tls-ring" is enabled on the iroh dependency`, "cfg(target_arch = \"wasm32\")",
		"ring has no post-quantum key exchange", "hybrid PQ key exchange disabled/omitted")
	contains(t, "wasm remediation", wasm.Remediation, "X25519MLKEM768", "aws-lc-rs")
	native := oneAt(t, fs, 12, "rust-cargo-tls-backend")
	contains(t, "native message", native.Message, "default features", `"tls-ring"`, "not(target_arch")
}

func TestCargoFeatureMappings(t *testing.T) {
	for _, tc := range []struct {
		name, toml string
		want       bool // a ring-backend finding on line 2
	}{
		{"iroh tls-ring", "[dependencies]\niroh = { version = \"1.1.0\", default-features = false, features = [\"tls-ring\"] }\n", true},
		{"iroh defaults include tls-ring", "[dependencies]\niroh = \"1.1.0\"\n", true},
		{"iroh defaults on an older major", "[dependencies]\niroh = \"0.90.0\"\n", false},
		{"iroh path dependency", "[dependencies]\niroh = { path = \"../iroh\" }\n", false},
		{"iroh aws-lc-rs only", "[dependencies]\niroh = { version = \"1.1.0\", default-features = false, features = [\"tls-aws-lc-rs\"] }\n", false},
		{"iroh workspace inheritance", "[dependencies]\niroh = { workspace = true }\n", false},
		{"iroh renamed package", "[dependencies]\ni = { package = \"iroh\", version = \"1.1.0\", default-features = false, features = [\"tls-ring\"] }\n", true},
		{"iroh in a table", "[dependencies.iroh]\nversion = \"1.1.0\"\ndefault-features = false\nfeatures = [\"tls-ring\"]\n", true},
		{"rustls ring only", "[dependencies]\nrustls = { version = \"0.23\", default-features = false, features = [\"ring\", \"std\"] }\n", true},
		{"rustls ring on top of defaults", "[dependencies]\nrustls = { version = \"0.23\", features = [\"ring\"] }\n", false},
		{"rustls ring plus aws_lc_rs", "[dependencies]\nrustls = { version = \"0.23\", default-features = false, features = [\"ring\", \"aws_lc_rs\"] }\n", false},
		{"rustls ring plus prefer-post-quantum", "[dependencies]\nrustls = { version = \"0.23\", default-features = false, features = [\"ring\", \"prefer-post-quantum\"] }\n", false},
		{"quinn rustls-ring", "[dependencies]\nquinn = { version = \"0.11\", default-features = false, features = [\"rustls-ring\"] }\n", true},
		{"quinn rustls alias", "[dependencies]\nquinn = { version = \"0.11\", default-features = false, features = [\"rustls\"] }\n", true},
		{"quinn defaults include rustls-ring", "[dependencies]\nquinn = \"0.11\"\n", true},
		{"quinn aws-lc-rs", "[dependencies]\nquinn = { version = \"0.11\", default-features = false, features = [\"rustls-aws-lc-rs\"] }\n", false},
		{"quinn defaults plus aws-lc-rs", "[dependencies]\nquinn = { version = \"0.11\", features = [\"rustls-aws-lc-rs\"] }\n", false},
		{"reqwest rustls-tls", "[dependencies]\nreqwest = { version = \"0.12\", default-features = false, features = [\"rustls-tls\"] }\n", true},
		{"reqwest rustls-tls-webpki-roots", "[dependencies]\nreqwest = { version = \"0.12\", features = [\"rustls-tls-webpki-roots\"] }\n", true},
		{"reqwest rustls-tls-native-roots", "[dependencies]\nreqwest = { version = \"0.12\", features = [\"rustls-tls-native-roots\"] }\n", true},
		{"reqwest no-provider variant", "[dependencies]\nreqwest = { version = \"0.12\", features = [\"rustls-tls-no-provider\"] }\n", false},
		{"reqwest 0.13 rustls (aws-lc-rs)", "[dependencies]\nreqwest = { version = \"0.13\", features = [\"rustls\"] }\n", false},
		{"reqwest json only", "[dependencies]\nreqwest = { version = \"0.13\", features = [\"json\"] }\n", false},
		{"tokio-rustls ring only", "[dependencies]\ntokio-rustls = { version = \"0.26\", default-features = false, features = [\"ring\"] }\n", true},
		{"tokio-rustls ring on defaults", "[dependencies]\ntokio-rustls = { version = \"0.26\", features = [\"ring\"] }\n", false},
		{"tokio-rustls aws_lc_rs", "[dependencies]\ntokio-rustls = { version = \"0.26\", default-features = false, features = [\"aws_lc_rs\"] }\n", false},
		{"hyper-rustls ring only", "[dependencies]\nhyper-rustls = { version = \"0.27\", default-features = false, features = [\"ring\", \"http1\"] }\n", true},
		{"hyper-rustls aws-lc-rs", "[dependencies]\nhyper-rustls = { version = \"0.27\", default-features = false, features = [\"aws-lc-rs\", \"http1\"] }\n", false},
		{"hyper-rustls defaults", "[dependencies]\nhyper-rustls = \"0.27\"\n", false},
		{"target-specific tokio-rustls", "[target.'cfg(unix)'.dependencies]\ntokio-rustls = { version = \"0.26\", default-features = false, features = [\"ring\"] }\n", true},
	} {
		fs := AnalyzeCargo("Cargo.toml", []byte(tc.toml))
		got := len(fs) == 1 && fs[0].Line == 2 && (fs[0].RuleID == "rust-cargo-tls-backend" || fs[0].RuleID == "rust-cargo-rustls-ring")
		if tc.name == "iroh in a table" {
			got = len(fs) == 1 && fs[0].Line == 1
		}
		if got != tc.want || (!tc.want && len(fs) != 0) {
			t.Errorf("%s: findings %+v, want ring finding=%v", tc.name, fs, tc.want)
		}
	}
}

func TestCargoRustlsRingKeepsItsRule(t *testing.T) {
	name, src := fixture0(t, "week1", "Cargo.toml")
	fs := AnalyzeCargo(name, src)
	f := oneAt(t, fs, 7, "rust-cargo-rustls-ring")
	contains(t, "rustls ring", f.Message, "ring crypto provider", "aws-lc-rs")
	contains(t, "rustls ring", f.Remediation, "aws_lc_rs")
}

func fixture0(t *testing.T, parts ...string) (string, []byte) {
	t.Helper()
	_, b := loadFixture(t, append([]string{"rust"}, parts...)...)
	return parts[len(parts)-1], b
}

func TestCargoRingResolutionNote(t *testing.T) {
	_, src := loadFixture(t, "rust", "syncoxiders", "p2p-transfer", "Cargo.toml")
	_, lock := loadFixture(t, "rust", "syncoxiders", "Cargo.lock")
	fs := AnalyzeCargo("Cargo.toml", src)

	with := NoteRingResolution(fs, lock)
	for _, f := range with {
		contains(t, "with lock", f.Message, "Cargo.lock confirms that ring 0.17.14 resolves")
	}
	without := NoteRingResolution(fs, []byte("version = 4\n\n"+lockPkgText("app", "0.1.0")))
	for _, f := range without {
		contains(t, "lock without ring", f.Message, "Cargo.lock has no ring package")
	}
	none := NoteRingResolution(fs, nil)
	for _, f := range none {
		contains(t, "no lock", f.Message, "No Cargo.lock was found")
	}
	if strings.Contains(fs[0].Message, "Cargo.lock") {
		t.Error("NoteRingResolution must not modify its input")
	}
}

// Fix 3 (manifest side): chksum-md5 is recognised as MD5.
func TestCargoChksumMd5IsMD5(t *testing.T) {
	name, src := loadFixture(t, "rust", "syncoxiders", "file-tree-merge", "Cargo.toml")
	fs := AnalyzeCargo(name, src)
	if len(fs) != 1 {
		t.Fatalf("want only chksum-md5 (anyhow is fine), got %+v", fs)
	}
	f := oneAt(t, fs, 8, "rust-cargo-dependency")
	if f.Algorithm != "MD5" || f.Severity != "critical" || f.Category != "classical-broken" || f.Library != "chksum-md5" {
		t.Errorf("chksum-md5: %+v", f)
	}
	contains(t, "chksum-md5", f.Message, "integrity checksum", "SHA-256")
}

func TestCargoNegativeFixtures(t *testing.T) {
	for _, dir := range []string{"aws-lc-rs", "sha2-only", "no-crypto-lock"} {
		name, src := loadFixture(t, "rust", "syncoxiders", "negative", dir, "Cargo.toml")
		if fs := AnalyzeCargo(name, src); len(fs) != 0 {
			t.Errorf("%s: negative manifest flagged: %+v", dir, fs)
		}
	}
}

func TestCargoManifestCuratedCratesStillFlagged(t *testing.T) {
	src := "[dependencies]\nrsa = \"0.9\"\np256 = \"0.13\"\nring = \"0.17\"\nopenssl = \"0.10\"\nsha-1 = \"0.10\"\nsha1_smol = \"1\"\nchksum-sha1 = \"0.0.0\"\nrustls = \"0.23\"\nsha2 = \"0.10\"\n"
	fs := AnalyzeCargo("Cargo.toml", []byte(src))
	if len(fs) != 7 {
		t.Fatalf("want 7 (rustls with default features and sha2 are not flagged), got %d: %+v", len(fs), fs)
	}
	if f := oneAt(t, fs, 3, "rust-cargo-dependency"); f.Severity != "critical" {
		t.Errorf("p256: %+v", f)
	}
	if f := oneAt(t, fs, 4, "rust-cargo-dependency"); f.Library != "ring" {
		t.Errorf("ring: %+v", f)
	}
}
