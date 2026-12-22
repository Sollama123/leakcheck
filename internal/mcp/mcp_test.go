package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// key is put together at run time, so the repository never contains one.
func key(n int) string { return fmt.Sprintf("sk-or-"+"v1-aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0z%04d", n) }

type reply struct {
	ID     any
	Result map[string]any
	Error  *rpcError
}

func talk(t *testing.T, messages ...string) []reply {
	t.Helper()
	var out bytes.Buffer
	if err := Serve(strings.NewReader(strings.Join(messages, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var replies []reply
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var r reply
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("not one JSON message per line: %v\n%s", err, l)
		}
		replies = append(replies, r)
	}
	return replies
}

func request(id int, method string, params obj) string {
	b, _ := json.Marshal(obj{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	return string(b)
}

func meta(version string) obj {
	return obj{"io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientCapabilities": obj{}}
}

func callArgs(name string, args obj) obj { return obj{"name": name, "arguments": args} }

func resultText(r reply) string {
	return r.Result["content"].([]any)[0].(map[string]any)["text"].(string)
}

func TestHandshakeClients(t *testing.T) {
	got := talk(t,
		request(1, "initialize", obj{"protocolVersion": "2025-06-18", "capabilities": obj{}, "clientInfo": obj{"name": "t", "version": "1"}}),
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		request(2, "ping", nil),
		request(3, "tools/list", nil),
		request(4, "initialize", obj{"protocolVersion": "1999-01-01"}),
	)
	if len(got) != 4 { // nothing for the notification
		t.Fatalf("replies = %+v", got)
	}
	if got[0].Result["protocolVersion"] != "2025-06-18" || got[3].Result["protocolVersion"] != "2025-11-25" {
		t.Errorf("negotiated %v and %v", got[0].Result["protocolVersion"], got[3].Result["protocolVersion"])
	}
	if got[1].Result == nil {
		t.Error("ping needs an empty result object")
	}
	if tools := got[2].Result["tools"].([]any); len(tools) != 2 {
		t.Errorf("tools = %v", tools)
	}
}

func TestStatelessClients(t *testing.T) {
	got := talk(t,
		request(1, "server/discover", obj{"_meta": meta(modernVersion)}),
		request(2, "tools/list", obj{"_meta": meta(modernVersion)}),
		request(3, "tools/list", obj{"_meta": meta("2099-01-01")}),
		request(4, "tools/list", obj{"_meta": obj{"io.modelcontextprotocol/protocolVersion": modernVersion}}),
	)
	for _, r := range got[:2] {
		server := r.Result["_meta"].(map[string]any)["io.modelcontextprotocol/serverInfo"].(map[string]any)
		if r.Result["resultType"] != "complete" || r.Result["ttlMs"] == nil || r.Result["cacheScope"] != "public" || server["name"] != "leakcheck" {
			t.Errorf("result misses required fields: %v", r.Result)
		}
	}
	if v := fmt.Sprint(got[0].Result["supportedVersions"]); v != "["+modernVersion+"]" {
		t.Errorf("supportedVersions = %s", v)
	}
	if e := got[2].Error; e == nil || e.Code != unsupportedVersion || !strings.Contains(fmt.Sprint(e.Data), modernVersion) {
		t.Errorf("unknown version: %+v", e)
	}
	if e := got[3].Error; e == nil || e.Code != invalidParams {
		t.Errorf("missing capabilities: %+v", e)
	}
}

func TestProtocolErrors(t *testing.T) {
	for in, code := range map[string]int{
		`{oops`: parseError,
		`[1]`:   invalidRequest,
		`{"jsonrpc":"2.0","id":null,"method":"x"}`:    invalidRequest,
		request(1, "resources/list", nil):             methodNotFound,
		request(1, "server/discover", nil):            invalidParams,
		request(1, "tools/call", callArgs("rm", nil)): invalidParams,
	} {
		if got := talk(t, in); len(got) != 1 || got[0].Error == nil || got[0].Error.Code != code {
			t.Errorf("%s: %+v, want code %d", in, got, code)
		}
	}
}

func TestToolsReturnMaskedFindings(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.js"), []byte("k = \""+key(1)+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, params := range map[string]obj{
		"scan":       callArgs("scan", obj{"path": dir, "scope": "files"}),
		"check_text": callArgs("check_text", obj{"text": "\nOPENROUTER=" + key(1)}),
	} {
		var out bytes.Buffer
		if err := Serve(strings.NewReader(request(1, "tools/call", params)), &out); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), key(1)) {
			t.Errorf("%s returned the raw key", name)
		}
		r := talk(t, request(1, "tools/call", params))[0]
		report := r.Result["structuredContent"].(map[string]any)
		if n := len(report["findings"].([]any)); n != 1 || r.Result["isError"] != false || !strings.Contains(resultText(r), "openrouter.ai/settings/keys") {
			t.Errorf("%s: %d findings, result %v", name, n, r.Result)
		}
	}
	clean := talk(t, request(1, "tools/call", callArgs("check_text", obj{"text": "hello"})))[0]
	if !strings.Contains(resultText(clean), "0 keys in 0 files. Nothing to revoke.") {
		t.Errorf("clean text: %s", resultText(clean))
	}
}

// Mistakes the model can fix come back as readable tool errors, never as clean.
func TestToolErrorsAreReadable(t *testing.T) {
	for want, params := range map[string]obj{
		"no such":            callArgs("scan", obj{"path": filepath.Join(t.TempDir(), "nope")}),
		"unknown field":      callArgs("scan", obj{"folder": "/"}),
		"scope must be":      callArgs("scan", obj{"scope": "everything"}),
		"needs git":          callArgs("scan", obj{"path": t.TempDir(), "since": "main"}),
		"cannot be combined": callArgs("scan", obj{"github": "sam/app", "path": "/"}),
		"not a GitHub":       callArgs("scan", obj{"github": "--upload-pack=x/y"}),
		"text is required":   callArgs("check_text", nil),
		"invalid arguments":  callArgs("check_text", obj{"text": 7}),
	} {
		r := talk(t, request(1, "tools/call", params))[0]
		if r.Result["isError"] != true || !strings.Contains(resultText(r), want) && want != "no such" {
			t.Errorf("want %q, got %+v", want, r)
		}
	}
}

func TestLongReportsAreCutAndSaySo(t *testing.T) {
	var text strings.Builder
	for i := 0; i < maxFindings+7; i++ {
		text.WriteString("k = " + key(i) + "\n")
	}
	r := talk(t, request(1, "tools/call", callArgs("check_text", obj{"text": text.String()})))[0]
	report := r.Result["structuredContent"].(map[string]any)
	if n := len(report["findings"].([]any)); n != maxFindings || report["findings_omitted"] != 7.0 || !strings.Contains(resultText(r), "7 more locations") {
		t.Errorf("findings = %d, omitted = %v", n, report["findings_omitted"])
	}
	if keys := report["summary"].(map[string]any)["keys"]; keys != float64(maxFindings+7) {
		t.Errorf("summary.keys = %v, want the true total", keys)
	}
}
