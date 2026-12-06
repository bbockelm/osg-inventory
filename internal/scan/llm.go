package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/jscompat"
	"github.com/djw8605/osg-inventory/internal/ordjson"
)

// toolsJSON defines the tools offered to the model.
const toolsJSON = `[
  {"type": "function", "function": {
    "name": "search_packages",
    "description": "Case-insensitive substring search over the full SBOM package lists of all images. Returns up to 50 'name version type' lines.",
    "parameters": {"type": "object", "properties": {"pattern": {"type": "string", "description": "Substring of a package name"}}, "required": ["pattern"]}}},
  {"type": "function", "function": {
    "name": "list_dir",
    "description": "List a directory inside a container's image filesystem. Directories end with '/'.",
    "parameters": {"type": "object", "properties": {
      "container": {"type": "string", "description": "Container name from the evidence"},
      "path": {"type": "string", "description": "Absolute directory path"}},
      "required": ["container", "path"]}}},
  {"type": "function", "function": {
    "name": "read_file",
    "description": "Read a text file inside a container's image filesystem (size-capped).",
    "parameters": {"type": "object", "properties": {
      "container": {"type": "string", "description": "Container name from the evidence"},
      "path": {"type": "string", "description": "Absolute file path"}},
      "required": ["container", "path"]}}},
  {"type": "function", "function": {
    "name": "submit_result",
    "description": "Submit the final summary and important software components. Call exactly once.",
    "parameters": {"type": "object", "properties": {
      "summary": {"type": "string", "description": "2-4 sentences: what it is, what it is for, who uses it"},
      "components": {"type": "array", "items": {"type": "object", "properties": {
        "name": {"type": "string", "description": "lowercase canonical name, e.g. tomcat"},
        "display_name": {"type": "string"},
        "version": {"type": ["string", "null"], "description": "version as found, or null if unknown"},
        "role": {"type": "string", "enum": ["server", "framework", "runtime", "application", "proxy", "sidecar"]},
        "container": {"type": "string", "description": "container name the component runs in"},
        "evidence": {"type": "string", "description": "where the name and version came from"},
        "confidence": {"type": "string", "enum": ["high", "medium", "low"]}},
        "required": ["name", "version", "role", "container", "evidence", "confidence"]}}},
      "required": ["summary", "components"]}}}
]`

// ToolDefinitions returns a fresh copy of the tool definitions offered to the model.
func ToolDefinitions() []any {
	v, err := ordjson.Parse([]byte(toolsJSON))
	if err != nil {
		panic(err)
	}
	return v.([]any)
}

const (
	maxRounds = 12
	// MaxToolOutputChars caps the tool output returned to the model in one conversation.
	MaxToolOutputChars = 40_000
	defaultMaxToolCall = 8
	minRetryAfter      = 30 * time.Second
	defaultRetryAfter  = 60 * time.Second
	chatTimeout        = 120 * time.Second
)

// ChatCreate sends one chat-completions request body and returns the response body.
type ChatCreate func(ctx context.Context, body *ordjson.Object) (*ordjson.Object, error)

// APIError is a non-success response from the model API.
type APIError struct {
	Status  int
	Header  http.Header
	Message string
}

func (e *APIError) Error() string { return e.Message }

// RateLimitedError says the model API refused the request for its rate limit; the scan is not
// recorded as failed, and scanning pauses for RetryAfter.
type RateLimitedError struct{ RetryAfter time.Duration }

func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("rate limited; retry after %d ms", e.RetryAfter.Milliseconds())
}

// retryAfter reads Retry-After (seconds or an HTTP date), at least 30 s, 60 s without one.
func retryAfter(h http.Header, now time.Time) time.Duration {
	v := h.Get("Retry-After")
	if v == "" {
		return defaultRetryAfter
	}
	if secs, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
		return max(minRetryAfter, time.Duration(secs*float64(time.Second)))
	}
	if at, err := http.ParseTime(v); err == nil {
		return max(minRetryAfter, at.Sub(now))
	}
	return defaultRetryAfter
}

func callModel(ctx context.Context, create ChatCreate, body *ordjson.Object) (*ordjson.Object, error) {
	resp, err := create(ctx, body)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusTooManyRequests {
			return nil, &RateLimitedError{RetryAfter: retryAfter(apiErr.Header, time.Now())}
		}
		return nil, err
	}
	return resp, nil
}

// NewChatCreate is ChatCreate against an OpenAI-compatible API (POST {base}/chat/completions
// with a bearer key), without retries and with a 120 s timeout.
func NewChatCreate(baseURL, apiKey string, client *http.Client) ChatCreate {
	if client == nil {
		client = &http.Client{}
	}
	url := strings.TrimRight(baseURL, "/") + "/chat/completions"
	return func(ctx context.Context, body *ordjson.Object) (*ordjson.Object, error) {
		ctx, cancel := context.WithTimeout(ctx, chatTimeout)
		defer cancel()
		b, err := ordjson.Marshal(body)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Bearer "+apiKey)
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("model API: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		if err != nil {
			return nil, fmt.Errorf("model API: %w", err)
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return nil, &APIError{Status: resp.StatusCode, Header: resp.Header, Message: apiErrorMessage(resp.StatusCode, data)}
		}
		v, err := ordjson.Parse(data)
		if err != nil {
			return nil, fmt.Errorf("model API: invalid response: %w", err)
		}
		o, ok := ordjson.Obj(v)
		if !ok {
			return nil, errors.New("model API: response is not an object")
		}
		return o, nil
	}
}

// apiErrorMessage is "<status> <message>", the message from the response's error object when
// it has one.
func apiErrorMessage(status int, body []byte) string {
	msg := strings.TrimSpace(string(body))
	if v, err := ordjson.Parse(body); err == nil {
		if o, ok := ordjson.Obj(v); ok {
			e := o.Get("error")
			if eo, ok := ordjson.Obj(e); ok {
				if m, ok := ordjson.Str(eo.Get("message")); ok {
					msg = m
				} else {
					msg = ordjson.MustString(eo)
				}
			} else if s, ok := ordjson.Str(e); ok {
				msg = s
			}
		}
	}
	if msg == "" {
		return fmt.Sprintf("%d status code (no body)", status)
	}
	if len(msg) > 2000 {
		msg = msg[:2000]
	}
	return fmt.Sprintf("%d %s", status, msg)
}

// Tools are the tools the model can call.
type Tools interface {
	SearchPackages(ctx context.Context, pattern string) (string, error)
	ListDir(ctx context.Context, container, path string) (string, error)
	ReadFile(ctx context.Context, container, path string) (string, error)
}

// Validator checks a submitted result. A *ValidationError is fed back to the model once.
type Validator[T any] func(raw any) (T, error)

// Conversation is a scan conversation's request.
type Conversation[T any] struct {
	Create       ChatCreate
	Model        string
	Evidence     *Evidence
	Tools        Tools
	MaxToolCalls int
	// Validate is optional; without it Output stays the zero value.
	Validate Validator[T]
}

// ConversationResult is what a finished conversation produced.
type ConversationResult[T any] struct {
	Raw         any
	ToolOutputs []string
	Output      T
}

func toolMessage(id any, content string) *ordjson.Object {
	return ordjson.NewObject().Set("role", "tool").Set("tool_call_id", id).Set("content", content)
}

func userMessage(content string) *ordjson.Object {
	return ordjson.NewObject().Set("role", "user").Set("content", content)
}

var forceSubmit = func() *ordjson.Object {
	return ordjson.NewObject().Set("type", "function").Set("function", ordjson.NewObject().Set("name", "submit_result"))
}

// FirstRequest builds the first chat-completions request of a conversation.
func FirstRequest(model string, ev *Evidence) *ordjson.Object {
	containers := strings.Join(ev.Containers(), ", ")
	if containers == "" {
		containers = "(none)"
	}
	messages := []any{
		ordjson.NewObject().Set("role", "system").Set("content", SystemPrompt),
		userMessage("Evidence for this endpoint (JSON):\n\n" + ev.Text() + "\n\n" +
			"Containers you can inspect with list_dir/read_file: " + containers + "."),
	}
	return ordjson.NewObject().Set("model", model).Set("messages", messages).Set("tools", ToolDefinitions()).Set("tool_choice", "auto")
}

type toolCall struct {
	id   any
	name string
	args any // the raw "arguments" value
	ref  *ordjson.Object
}

func functionCalls(msg *ordjson.Object) []toolCall {
	raw, _ := ordjson.Arr(msg.Get("tool_calls"))
	var out []toolCall
	for _, c := range raw {
		co, ok := ordjson.Obj(c)
		if !ok {
			continue
		}
		if t, _ := ordjson.Str(co.Get("type")); t != "function" {
			continue
		}
		fn, _ := ordjson.Obj(co.Get("function"))
		name, _ := ordjson.Str(fn.Get("name"))
		out = append(out, toolCall{id: co.Get("id"), name: name, args: fn.Get("arguments"), ref: co})
	}
	return out
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case string:
		return x != ""
	case bool:
		return x
	case float64:
		return x != 0
	}
	return true
}

func tryJSON(v any) any {
	s, ok := ordjson.Str(v)
	if !ok || s == "" {
		return nil
	}
	t := jscompat.Trim(s)
	t = fenceOpen.ReplaceAllString(t, "")
	t = fenceClose.ReplaceAllString(t, "")
	parsed, err := ordjson.Parse([]byte(t))
	if err != nil {
		return nil
	}
	return parsed
}

func argString(args any, key, def string) string {
	o, ok := ordjson.Obj(args)
	if !ok {
		return def
	}
	v := o.Get(key)
	if v == nil {
		return def
	}
	return ordjson.String(v)
}

var (
	fenceOpen  = regexp.MustCompile("(?i)^```(?:json)?\\s*")
	fenceClose = regexp.MustCompile("```\\s*$")
	// firstArg is the argument each tool reads first (named in the error for null arguments).
	firstArg = map[string]string{"search_packages": "pattern", "list_dir": "container", "read_file": "container"}
)

// parseArguments is JSON.parse(arguments) on a tool call's arguments value.
func parseArguments(v any) (any, error) {
	if v == nil {
		return nil, errors.New("arguments missing")
	}
	return ordjson.Parse([]byte(ordjson.String(v)))
}

func execTool(ctx context.Context, tools Tools, c toolCall) string {
	raw := c.args
	if !truthy(raw) {
		raw = "{}"
	}
	args, err := parseArguments(raw)
	if err != nil {
		return "error: arguments are not valid JSON"
	}
	if _, known := firstArg[c.name]; known && args == nil {
		return "error: Cannot read properties of null (reading '" + firstArg[c.name] + "')"
	}
	var out string
	switch c.name {
	case "search_packages":
		out, err = tools.SearchPackages(ctx, argString(args, "pattern", ""))
	case "list_dir":
		out, err = tools.ListDir(ctx, argString(args, "container", ""), argString(args, "path", "/"))
	case "read_file":
		out, err = tools.ReadFile(ctx, argString(args, "container", ""), argString(args, "path", ""))
	default:
		return "error: unknown tool " + c.name
	}
	if err != nil {
		return "error: " + err.Error()
	}
	return out
}

// conversation is the state of one RunConversation.
type conversation[T any] struct {
	a            Conversation[T]
	maxToolCalls int
	messages     []any
	toolOutputs  []string
	used         int
	outputChars  int
	repairsLeft  int
	forced       bool
}

// accept returns the result, or feedback for the model when a repair is allowed.
func (c *conversation[T]) accept(raw any, callID any) (*ConversationResult[T], string, error) {
	res := &ConversationResult[T]{Raw: raw, ToolOutputs: c.toolOutputs}
	if c.a.Validate == nil {
		return res, "", nil
	}
	out, err := c.a.Validate(raw)
	if err == nil {
		res.Output = out
		return res, "", nil
	}
	var verr *ValidationError
	if !errors.As(err, &verr) || c.repairsLeft <= 0 || !truthy(callID) {
		return nil, "", err
	}
	return nil, "error: " + verr.Msg + ". Fix the result and call submit_result again.", nil
}

// submitted handles a submit_result call: a result, or the feedback sent back for a repair.
func (c *conversation[T]) submitted(calls []toolCall, submit int) (*ConversationResult[T], error) {
	var feedback string
	parsed, perr := parseArguments(calls[submit].args)
	if perr != nil {
		if c.repairsLeft <= 0 {
			return nil, invalid("submit_result arguments are not valid JSON")
		}
		feedback = "error: submit_result arguments are not valid JSON. Call submit_result again with valid JSON."
	} else {
		res, fb, err := c.accept(parsed, calls[submit].id)
		if err != nil || res != nil {
			return res, err
		}
		feedback = fb
	}
	c.repairsLeft--
	for i, tc := range calls {
		content := "error: not executed"
		if i == submit {
			content = feedback
		}
		c.messages = append(c.messages, toolMessage(tc.id, content))
	}
	c.forced = true
	return nil, nil
}

// runTools executes the tool calls within the call and output budgets.
func (c *conversation[T]) runTools(ctx context.Context, calls []toolCall) {
	for _, tc := range calls {
		var out string
		if c.used >= c.maxToolCalls {
			out = "error: tool budget exhausted; call submit_result now"
		} else {
			c.used++
			out = execTool(ctx, c.a.Tools, tc)
			left := MaxToolOutputChars - c.outputChars
			switch {
			case left <= 0:
				out = "error: tool output budget exhausted; call submit_result now"
			case ordjson.UTF16Len(out) > left:
				out = ordjson.UTF16Prefix(out, left) + "…[truncated: tool output budget reached]"
			}
			c.outputChars += min(ordjson.UTF16Len(out), max(left, 0))
			c.toolOutputs = append(c.toolOutputs, out)
		}
		c.messages = append(c.messages, toolMessage(tc.id, out))
	}
	if c.used >= c.maxToolCalls && !c.forced {
		c.messages = append(c.messages, userMessage("Tool budget exhausted. Call submit_result now."))
		c.forced = true
	}
}

func firstMessage(resp *ordjson.Object) *ordjson.Object {
	choices, _ := ordjson.Arr(resp.Get("choices"))
	if len(choices) == 0 {
		return nil
	}
	c0, _ := ordjson.Obj(choices[0])
	msg, _ := ordjson.Obj(c0.Get("message"))
	return msg
}

// RunConversation asks the model about the evidence, runs the tools it calls (within a call
// and output budget), and returns its submitted result. A result that fails validation, or
// submit arguments that are not JSON, are fed back once for a correction.
func RunConversation[T any](ctx context.Context, a Conversation[T]) (ConversationResult[T], error) {
	c := &conversation[T]{a: a, maxToolCalls: a.MaxToolCalls, toolOutputs: []string{}, repairsLeft: 1}
	if c.maxToolCalls == 0 {
		c.maxToolCalls = defaultMaxToolCall
	}
	req := FirstRequest(a.Model, a.Evidence)
	c.messages, _ = ordjson.Arr(req.Get("messages"))
	tools := req.Get("tools")

	for round := 0; round < maxRounds; round++ {
		choice := any("auto")
		if c.forced {
			choice = forceSubmit()
		}
		body := ordjson.NewObject().Set("model", a.Model).Set("messages", slices.Clone(c.messages)).Set("tools", tools).Set("tool_choice", choice)
		resp, err := callModel(ctx, a.Create, body)
		if err != nil {
			return ConversationResult[T]{}, err
		}
		msg := firstMessage(resp)
		if msg == nil {
			return ConversationResult[T]{}, invalid("model returned no message")
		}
		c.messages = append(c.messages, msg)

		calls := functionCalls(msg)
		if submit := slices.IndexFunc(calls, func(tc toolCall) bool { return tc.name == "submit_result" }); submit >= 0 {
			res, err := c.submitted(calls, submit)
			if err != nil {
				return ConversationResult[T]{}, err
			}
			if res != nil {
				return *res, nil
			}
			continue
		}
		if len(calls) > 0 {
			c.runTools(ctx, calls)
			continue
		}
		if parsed, ok := ordjson.Obj(tryJSON(msg.Get("content"))); ok && parsed.Has("summary") {
			res, _, err := c.accept(parsed, nil)
			if err != nil {
				return ConversationResult[T]{}, err
			}
			if res != nil {
				return *res, nil
			}
		}
		if c.forced {
			break
		}
		c.messages = append(c.messages, userMessage("Call submit_result with your answer now."))
		c.forced = true
	}
	return ConversationResult[T]{}, invalid("model did not submit a result")
}
