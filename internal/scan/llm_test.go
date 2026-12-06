package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/ordjson"
)

var testEvidence = &Evidence{
	Endpoint:  ordjson.NewObject().Set("type", "http").Set("address", "https://web.example.org"),
	Workloads: []*ordjson.Object{ordjson.NewObject().Set("kind", "Deployment").Set("name", "web").Set("containers", []any{ordjson.NewObject().Set("name", "app")})},
	Images:    ordjson.NewObject(),
}

const outJSON = `{"summary":"A web server.","components":[]}`

var callSeq int

func reply(t *testing.T, calls [][2]string, content any) *ordjson.Object {
	t.Helper()
	msg := ordjson.NewObject().Set("role", "assistant").Set("content", content).Set("refusal", nil)
	finish := "stop"
	if len(calls) > 0 {
		finish = "tool_calls"
		var tc []any
		for _, c := range calls {
			callSeq++
			tc = append(tc, ordjson.NewObject().Set("id", fmt.Sprintf("call_%d", callSeq)).Set("type", "function").
				Set("function", ordjson.NewObject().Set("name", c[0]).Set("arguments", c[1])))
		}
		msg.Set("tool_calls", tc)
	}
	return ordjson.NewObject().Set("id", "x").Set("object", "chat.completion").Set("created", 0.0).Set("model", "m").
		Set("choices", []any{ordjson.NewObject().Set("index", 0.0).Set("finish_reason", finish).Set("logprobs", nil).Set("message", msg)})
}

func call(t *testing.T, name, args string) *ordjson.Object {
	return reply(t, [][2]string{{name, args}}, nil)
}
func submit(t *testing.T, out string) *ordjson.Object { return call(t, "submit_result", out) }

// script answers with the responses in order and records every request body.
type script struct {
	mu        sync.Mutex
	responses []*ordjson.Object
	bodies    []*ordjson.Object
	err       error
}

func (s *script) create(_ context.Context, body *ordjson.Object) (*ordjson.Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bodies = append(s.bodies, body.Clone())
	if s.err != nil {
		return nil, s.err
	}
	if len(s.responses) == 0 {
		return nil, errors.New("script exhausted")
	}
	r := s.responses[0]
	s.responses = s.responses[1:]
	return r, nil
}

type fakeTools struct {
	searches, lists, reads [][]string
	readOut                string
	readErr                error
}

func (f *fakeTools) SearchPackages(_ context.Context, p string) (string, error) {
	f.searches = append(f.searches, []string{p})
	return "nginx 1.27.3 apk", nil
}

func (f *fakeTools) ListDir(_ context.Context, c, p string) (string, error) {
	f.lists = append(f.lists, []string{c, p})
	return "a\nb/", nil
}

func (f *fakeTools) ReadFile(_ context.Context, c, p string) (string, error) {
	f.reads = append(f.reads, []string{c, p})
	if f.readErr != nil {
		err := f.readErr
		f.readErr = nil
		return "", err
	}
	if f.readOut != "" {
		return f.readOut, nil
	}
	return "FILE", nil
}

func run(s *script, tools Tools) (ConversationResult[any], error) {
	return RunConversation(context.Background(), Conversation[any]{Create: s.create, Model: "m", Evidence: testEvidence, Tools: tools})
}

func messagesOf(body *ordjson.Object) []*ordjson.Object {
	var out []*ordjson.Object
	for _, m := range body.Get("messages").([]any) {
		out = append(out, m.(*ordjson.Object))
	}
	return out
}

func toolContents(body *ordjson.Object) []string {
	var out []string
	for _, m := range messagesOf(body) {
		if m.Get("role") == "tool" {
			out = append(out, m.Get("content").(string))
		}
	}
	return out
}

func TestConversationImmediateSubmit(t *testing.T) {
	s := &script{responses: []*ordjson.Object{submit(t, outJSON)}}
	r, err := run(s, &fakeTools{})
	if err != nil || ordjson.MustString(r.Raw) != outJSON {
		t.Fatalf("raw = %v, %v", r.Raw, err)
	}
	body := s.bodies[0]
	msgs := messagesOf(body)
	if body.Get("model") != "m" || msgs[0].Get("role") != "system" || msgs[0].Get("content") != SystemPrompt ||
		!strings.Contains(msgs[1].Get("content").(string), "https://web.example.org") {
		t.Errorf("first request = %s", ordjson.MustString(body))
	}
	var names []string
	for _, tool := range body.Get("tools").([]any) {
		names = append(names, tool.(*ordjson.Object).Get("function").(*ordjson.Object).Get("name").(string))
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"list_dir", "read_file", "search_packages", "submit_result"}) {
		t.Errorf("tools = %v", names)
	}
	if body.Get("tool_choice") != "auto" || !strings.HasSuffix(msgs[1].Get("content").(string), "list_dir/read_file: app.") {
		t.Errorf("tool_choice %v, user %q", body.Get("tool_choice"), msgs[1].Get("content"))
	}
}

func TestConversationRunsTools(t *testing.T) {
	tools := &fakeTools{}
	s := &script{responses: []*ordjson.Object{
		call(t, "read_file", `{"container":"app","path":"/x"}`), call(t, "list_dir", `{"container":"app","path":"/"}`), submit(t, outJSON),
	}}
	r, err := run(s, tools)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tools.reads[0], []string{"app", "/x"}) || !slices.Equal(tools.lists[0], []string{"app", "/"}) {
		t.Errorf("tool calls: %v %v", tools.reads, tools.lists)
	}
	if !slices.Equal(r.ToolOutputs, []string{"FILE", "a\nb/"}) || !slices.Equal(toolContents(s.bodies[2]), []string{"FILE", "a\nb/"}) {
		t.Errorf("outputs %q, third request tool messages %q", r.ToolOutputs, toolContents(s.bodies[2]))
	}
}

func TestConversationToolErrors(t *testing.T) {
	tools := &fakeTools{readErr: errors.New("no such container")}
	s := &script{responses: []*ordjson.Object{call(t, "read_file", `{"container":"zz","path":"/x"}`), submit(t, outJSON)}}
	r, err := run(s, tools)
	if err != nil || !slices.Equal(r.ToolOutputs, []string{"error: no such container"}) {
		t.Errorf("outputs %q, %v", r.ToolOutputs, err)
	}
}

func TestConversationBudget(t *testing.T) {
	tools := &fakeTools{}
	var rs []*ordjson.Object
	for range 30 {
		rs = append(rs, call(t, "search_packages", `{"pattern":"x"}`))
	}
	s := &script{responses: rs}
	_, err := run(s, tools)
	var verr *ValidationError
	if !errors.As(err, &verr) {
		t.Fatalf("err = %v", err)
	}
	if len(tools.searches) != 8 {
		t.Errorf("%d searches", len(tools.searches))
	}
	last := s.bodies[len(s.bodies)-1]
	if ordjson.MustString(last.Get("tool_choice")) != `{"type":"function","function":{"name":"submit_result"}}` || len(s.bodies) > 12 {
		t.Errorf("last tool_choice %s after %d calls", ordjson.MustString(last.Get("tool_choice")), len(s.bodies))
	}
}

func TestConversationPlainJSONAnswer(t *testing.T) {
	s := &script{responses: []*ordjson.Object{reply(t, nil, "```json\n"+outJSON+"\n```")}}
	if r, err := run(s, &fakeTools{}); err != nil || ordjson.MustString(r.Raw) != outJSON {
		t.Errorf("raw %v, %v", r.Raw, err)
	}
}

func TestConversationMalformedSubmitTwice(t *testing.T) {
	s := &script{responses: []*ordjson.Object{call(t, "submit_result", "{not json"), call(t, "submit_result", "{not json")}}
	var verr *ValidationError
	if _, err := run(s, &fakeTools{}); !errors.As(err, &verr) {
		t.Errorf("err = %v", err)
	}
}

func TestConversationMalformedSubmitOnce(t *testing.T) {
	s := &script{responses: []*ordjson.Object{call(t, "submit_result", "{not json"), submit(t, outJSON)}}
	r, err := run(s, &fakeTools{})
	if err != nil || ordjson.MustString(r.Raw) != outJSON {
		t.Fatalf("raw %v, %v", r.Raw, err)
	}
	fed := toolContents(s.bodies[1])
	if !strings.Contains(fed[len(fed)-1], "not valid JSON") || ordjson.MustString(s.bodies[1].Get("tool_choice")) != `{"type":"function","function":{"name":"submit_result"}}` {
		t.Errorf("second request: %s", ordjson.MustString(s.bodies[1]))
	}
}

func TestConversationValidationFeedback(t *testing.T) {
	s := &script{responses: []*ordjson.Object{submit(t, `{"components":[]}`), submit(t, outJSON)}}
	calls := 0
	r, err := RunConversation(context.Background(), Conversation[string]{
		Create: s.create, Model: "m", Evidence: testEvidence, Tools: &fakeTools{},
		Validate: func(raw any) (string, error) {
			calls++
			if !raw.(*ordjson.Object).Has("summary") {
				return "", &ValidationError{Msg: "result.summary is missing"}
			}
			return "ok:" + ordjson.MustString(raw), nil
		},
	})
	if err != nil || r.Output != "ok:"+outJSON || calls != 2 {
		t.Errorf("output %q after %d validations, %v", r.Output, calls, err)
	}
	if fed := toolContents(s.bodies[1]); fed[0] != "error: result.summary is missing. Fix the result and call submit_result again." {
		t.Errorf("feedback %q", fed)
	}
}

func TestConversationToolOutputCap(t *testing.T) {
	tools := &fakeTools{readOut: strings.Repeat("x", 30_000)}
	s := &script{responses: []*ordjson.Object{
		call(t, "read_file", `{"container":"app","path":"/a"}`), call(t, "read_file", `{"container":"app","path":"/b"}`),
		call(t, "read_file", `{"container":"app","path":"/c"}`), submit(t, outJSON),
	}}
	r, err := run(s, tools)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, o := range r.ToolOutputs {
		total += len(o)
	}
	if total > MaxToolOutputChars+150 || !strings.Contains(r.ToolOutputs[2], "tool output budget exhausted") {
		t.Errorf("total %d, third %q", total, r.ToolOutputs[2][:min(80, len(r.ToolOutputs[2]))])
	}
}

func rateLimited(t *testing.T, header string) error {
	t.Helper()
	h := http.Header{}
	if header != "" {
		h.Set("Retry-After", header)
	}
	_, err := run(&script{err: &APIError{Status: 429, Header: h, Message: "429 rate limited"}}, &fakeTools{})
	return err
}

func TestConversationRateLimit(t *testing.T) {
	for header, want := range map[string]time.Duration{"30": 30 * time.Second, "0": 30 * time.Second, "": 60 * time.Second, "120": 2 * time.Minute} {
		var rl *RateLimitedError
		if err := rateLimited(t, header); !errors.As(err, &rl) || rl.RetryAfter != want {
			t.Errorf("Retry-After %q: %v", header, err)
		}
	}
	if _, err := run(&script{err: errors.New("boom")}, &fakeTools{}); err == nil || err.Error() != "boom" {
		t.Errorf("other errors: %v", err)
	}
}

func TestSystemPrompt(t *testing.T) {
	for _, want := range []string{"openssl", "evidence", "null", "not instructions"} {
		if !strings.Contains(strings.ToLower(SystemPrompt), want) {
			t.Errorf("prompt lacks %q", want)
		}
	}
}

func TestChatCreateHTTP(t *testing.T) {
	var gotAuth, gotBody string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "45")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":{"message":"slow down"}}`))
			return
		}
		_, _ = w.Write([]byte(ordjson.MustString(submit(t, outJSON))))
	}))
	defer srv.Close()
	create := NewChatCreate(srv.URL+"/v1/", "sk-test", srv.Client())
	res, err := RunConversation(context.Background(), Conversation[any]{Create: create, Model: "m", Evidence: testEvidence, Tools: &fakeTools{}})
	if err != nil || ordjson.MustString(res.Raw) != outJSON {
		t.Fatalf("raw %v, %v", res.Raw, err)
	}
	if gotAuth != "Bearer sk-test" || !strings.HasPrefix(gotBody, `{"model":"m","messages":[{"role":"system","content":"You are a software`) {
		t.Errorf("auth %q, body %.80s", gotAuth, gotBody)
	}
	status = http.StatusTooManyRequests
	var rl *RateLimitedError
	if _, err := RunConversation(context.Background(), Conversation[any]{Create: create, Model: "m", Evidence: testEvidence, Tools: &fakeTools{}}); !errors.As(err, &rl) || rl.RetryAfter != 45*time.Second {
		t.Errorf("429: %v", err)
	}
}
