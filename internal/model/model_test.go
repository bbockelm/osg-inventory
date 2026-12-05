package model

import (
	"encoding/json"
	"testing"
	"time"
)

func TestFormatTime(t *testing.T) {
	cases := map[time.Time]string{
		time.Date(2026, 12, 5, 20, 1, 2, 170_999_999, time.UTC):             "2026-12-05T20:01:02.170Z",
		time.Date(2026, 12, 5, 14, 1, 2, 0, time.FixedZone("CST", -6*3600)): "2026-12-05T20:01:02.000Z",
	}
	for in, want := range cases {
		if got := FormatTime(in); got != want {
			t.Errorf("FormatTime(%v) = %q, want %q", in, got, want)
		}
	}
	p, err := ParseTime("2026-12-05T20:01:02.170Z")
	if err != nil || FormatTime(p) != "2026-12-05T20:01:02.170Z" {
		t.Errorf("round trip: %v %v", p, err)
	}
	if _, err := ParseTime("yesterday"); err == nil {
		t.Error("ParseTime accepted garbage")
	}
}

func TestMarshalJSONLikeJavaScript(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{"<a href='x'>&</a>", `"<a href='x'>&</a>"`},
		{"line\u2028sep\u2029", "\"line\u2028sep\u2029\""},
		{"back\\u2028slash", `"back\\u2028slash"`},
		{"\b\f\x01", `"\b\f\u0001"`},
		{map[string]any{"b": 1, "a": []int{}}, `{"a":[],"b":1}`},
	}
	for _, c := range cases {
		b, err := MarshalJSON(c.in)
		if err != nil || string(b) != c.want {
			t.Errorf("MarshalJSON(%q) = %s, %v; want %s", c.in, b, err, c.want)
		}
	}
	b, err := MarshalJSONIndent(map[string]any{"a": []int{1}, "e": []int{}, "o": map[string]int{}}, "  ")
	if want := "{\n  \"a\": [\n    1\n  ],\n  \"e\": [],\n  \"o\": {}\n}"; err != nil || string(b) != want {
		t.Errorf("indent = %q, %v", b, err)
	}
}

func TestOptionalFieldsJSON(t *testing.T) {
	c := ContainerInfo{Name: "a", Image: "i", Ports: []ContainerPort{{ContainerPort: 80, HostPort: Ptr(0)}},
		Env: []EnvVar{{Name: "E", Value: Ptr("")}, {Name: "F", From: "secret:s/k"}}, Mounts: []Mount{{MountPath: "/m", ConfigMapData: map[string]string{}}},
		Args: []string{}}
	b, err := MarshalJSON(c)
	want := `{"name":"a","image":"i","primary":false,"ports":[{"containerPort":80,"hostPort":0}],"env":[{"name":"E","value":""},{"name":"F","from":"secret:s/k"}],"mounts":[{"mountPath":"/m","configMapData":{}}],"args":[]}`
	if err != nil || string(b) != want {
		t.Errorf("container =\n%s\nwant\n%s", b, want)
	}
	wl := BackendWorkload{Kind: "K", Name: "n", Containers: []ContainerInfo{}, CustomResource: &CustomResource{Kind: "C", Name: "c", Spec: json.RawMessage(`{"z":1,"a":2}`), Version: "1"}}
	b, err = MarshalJSON(wl)
	want = `{"kind":"K","name":"n","containers":[],"customResource":{"kind":"C","name":"c","spec":{"z":1,"a":2},"version":"1"}}`
	if err != nil || string(b) != want {
		t.Errorf("workload =\n%s\nwant\n%s", b, want)
	}
}

func TestPortRef(t *testing.T) {
	for _, c := range []struct {
		p    PortRef
		want string
	}{{PortNumber(80), `80`}, {PortName("http"), `"http"`}} {
		b, err := json.Marshal(c.p)
		if err != nil || string(b) != c.want {
			t.Errorf("marshal %+v = %s", c.p, b)
		}
		var back PortRef
		if err := json.Unmarshal(b, &back); err != nil || back != c.p {
			t.Errorf("unmarshal %s = %+v, %v", b, back, err)
		}
	}
	var p PortRef
	if err := json.Unmarshal([]byte(`true`), &p); err == nil {
		t.Error("a boolean port was accepted")
	}
}
