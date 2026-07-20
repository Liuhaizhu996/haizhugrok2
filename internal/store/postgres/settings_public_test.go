package postgres

import (
	"encoding/json"
	"strings"
	"testing"
)

func assertPublicPayloadOmits(t *testing.T, value any, secrets ...string) {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal public payload: %v", err)
	}
	text := string(payload)
	for _, secret := range secrets {
		if strings.Contains(text, secret) {
			t.Fatalf("public payload leaked %q: %s", secret, text)
		}
	}
}

func TestPublicRegistrationConfigMasksCredentialsWithoutMutatingRaw(t *testing.T) {
	raw := map[string]any{
		"mail_provider":   "moemail",
		"moemail_api_key": "mail-secret-sentinel",
		"yescaptcha_key":  "captcha-secret-sentinel",
		"proxy":           "vless://uuid-secret-sentinel@node.example:443",
		"proxy_username":  "proxy-user-sentinel",
		"proxy_password":  "proxy-password-sentinel",
	}

	public := publicRegistrationConfig(raw)
	for _, key := range []string{
		"moemail_api_key", "yescaptcha_key", "proxy", "proxy_username", "proxy_password",
	} {
		if public[key] != publicSecretMask || public[key+"_set"] != true {
			t.Fatalf("%s was not represented as a set masked secret: %#v", key, public)
		}
	}
	if public["mail_provider"] != "moemail" {
		t.Fatalf("non-secret registration config was lost: %#v", public)
	}
	assertPublicPayloadOmits(
		t,
		public,
		"mail-secret-sentinel",
		"captcha-secret-sentinel",
		"uuid-secret-sentinel",
		"proxy-user-sentinel",
		"proxy-password-sentinel",
	)
	if raw["proxy"] != "vless://uuid-secret-sentinel@node.example:443" || raw["moemail_api_key"] != "mail-secret-sentinel" {
		t.Fatalf("raw registration config was mutated: %#v", raw)
	}
}

func TestPublicOutboundProxyConfigMasksCredentialsWithoutMutatingRaw(t *testing.T) {
	raw := map[string]any{
		"enabled":        true,
		"proxy":          "http://raw-user:raw-password@proxy.example:8080",
		"proxy_username": "shared-user-sentinel",
		"proxy_password": "shared-password-sentinel",
		"proxy_strategy": "sticky",
	}

	public := publicOutboundProxyConfig(raw)
	for _, key := range outboundProxyPublicSecretKeys {
		if public[key] != publicSecretMask || public[key+"_set"] != true {
			t.Fatalf("%s was not represented as a set masked secret: %#v", key, public)
		}
	}
	if public["proxy_strategy"] != "sticky" || public["enabled"] != true {
		t.Fatalf("non-secret outbound config was lost: %#v", public)
	}
	assertPublicPayloadOmits(
		t,
		public,
		"raw-user",
		"raw-password",
		"shared-user-sentinel",
		"shared-password-sentinel",
	)
	if raw["proxy_password"] != "shared-password-sentinel" {
		t.Fatalf("raw outbound config was mutated: %#v", raw)
	}
	if !isPublicSecretMask(public["proxy"]) || !isOutboundProxySecretKey("proxy") {
		t.Fatalf("public proxy mask is not recognized by the write path")
	}
}

func TestPublicIntegrationConfigsRemoveReachableSecrets(t *testing.T) {
	subRaw := map[string]any{
		"enabled":  true,
		"base_url": "https://sub2api.example",
		"email":    "admin@example.test",
		"password": "sub-password-sentinel",
		"token":    "sub-token-sentinel",
	}
	subPublic := publicIntegrationConfig("sub2api_config", subRaw)
	if subPublic["has_password"] != true {
		t.Fatalf("sub2api password presence was lost: %#v", subPublic)
	}
	if _, ok := subPublic["password"]; ok {
		t.Fatalf("sub2api password field is still public: %#v", subPublic)
	}
	if _, ok := subPublic["token"]; ok {
		t.Fatalf("sub2api token field is still public: %#v", subPublic)
	}

	cliRaw := map[string]any{
		"enabled":        true,
		"base_url":       "https://cliproxy.example",
		"management_key": "management-key-sentinel",
	}
	cliPublic := publicIntegrationConfig("cliproxyapi_config", cliRaw)
	if cliPublic["has_management_key"] != true {
		t.Fatalf("CLIProxyAPI key presence was lost: %#v", cliPublic)
	}
	if _, ok := cliPublic["management_key"]; ok {
		t.Fatalf("CLIProxyAPI management key is still public: %#v", cliPublic)
	}

	assertPublicPayloadOmits(
		t,
		map[string]any{"sub2api_config": subPublic, "cliproxyapi_config": cliPublic},
		"sub-password-sentinel",
		"sub-token-sentinel",
		"management-key-sentinel",
	)
	if subRaw["password"] != "sub-password-sentinel" || cliRaw["management_key"] != "management-key-sentinel" {
		t.Fatalf("raw integration config was mutated: sub=%#v cli=%#v", subRaw, cliRaw)
	}
}
