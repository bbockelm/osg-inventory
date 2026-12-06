// Package backup uploads snapshots of the inventory database (and its JSON export) to an
// S3-compatible bucket, signed with AWS Signature Version 4.
package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/jscompat"
)

// Target is an S3-compatible bucket addressed path-style: https://host/bucket[/prefix].
type Target struct {
	Endpoint        string
	Bucket          string
	Prefix          string
	Region          string
	AccessKeyID     string
	SecretAccessKey string
}

// TargetFrom is the target of the worker's backup configuration.
func TargetFrom(c *config.BackupConfig) Target {
	return Target{Endpoint: c.Endpoint, Bucket: c.Bucket, Prefix: c.Prefix, Region: c.Region,
		AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey}
}

// Describe is where a target writes, for logs and /status; it never includes credentials.
func (t Target) Describe() string {
	s := t.Endpoint + "/" + t.Bucket
	if t.Prefix != "" {
		s += "/" + t.Prefix
	}
	return s
}

// uriEncode percent-encodes everything but RFC 3986 unreserved characters.
func uriEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// SignInput is a request to sign.
type SignInput struct {
	Method          string
	URL             *url.URL
	Region          string
	AccessKeyID     string
	SecretAccessKey string
	// PayloadHash is the hex SHA-256 of the body.
	PayloadHash string
	// Headers are extra headers to sign (host, x-amz-date and x-amz-content-sha256 are added).
	Headers map[string]string
	Now     time.Time
}

var spaceRuns = regexp.MustCompile(`\s+`)

// hostOf is the URL's host as a browser reports it: without the scheme's default port.
func hostOf(u *url.URL) string {
	host, port, err := net.SplitHostPort(u.Host)
	if err == nil && ((u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80")) {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return u.Host
}

// SignS3 is AWS Signature Version 4 for S3: it returns every header to send (lowercase names),
// Authorization included, Host excluded (the HTTP client sets it from the URL).
func SignS3(a SignInput) map[string]string {
	amzDate := a.Now.UTC().Format("20060102T150405Z")
	date := amzDate[:8]
	headers := map[string]string{}
	for k, v := range a.Headers {
		headers[strings.ToLower(k)] = spaceRuns.ReplaceAllString(jscompat.Trim(v), " ")
	}
	headers["host"] = hostOf(a.URL)
	headers["x-amz-date"] = amzDate
	headers["x-amz-content-sha256"] = a.PayloadHash
	names := make([]string, 0, len(headers))
	for n := range headers {
		names = append(names, n)
	}
	sort.Strings(names)

	segs := strings.Split(a.URL.EscapedPath(), "/")
	for i, s := range segs {
		if dec, err := url.PathUnescape(s); err == nil {
			s = dec
		}
		segs[i] = uriEncode(s)
	}
	type kv struct{ k, v string }
	var query []kv
	if q, err := url.ParseQuery(a.URL.RawQuery); err == nil {
		for k, vs := range q {
			for _, v := range vs {
				query = append(query, kv{uriEncode(k), uriEncode(v)})
			}
		}
	}
	sort.Slice(query, func(i, j int) bool {
		if query[i].k != query[j].k {
			return query[i].k < query[j].k
		}
		return query[i].v < query[j].v
	})
	qparts := make([]string, len(query))
	for i, p := range query {
		qparts[i] = p.k + "=" + p.v
	}
	var canonHeaders strings.Builder
	for _, n := range names {
		canonHeaders.WriteString(n + ":" + headers[n] + "\n")
	}
	signed := strings.Join(names, ";")
	canonical := strings.Join([]string{a.Method, strings.Join(segs, "/"), strings.Join(qparts, "&"), canonHeaders.String(), signed, a.PayloadHash}, "\n")
	scope := date + "/" + a.Region + "/s3/aws4_request"
	toSign := strings.Join([]string{"AWS4-HMAC-SHA256", amzDate, scope, sha256Hex([]byte(canonical))}, "\n")
	key := hmacSHA256(hmacSHA256(hmacSHA256(hmacSHA256([]byte("AWS4"+a.SecretAccessKey), date), a.Region), "s3"), "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(key, toSign))
	delete(headers, "host")
	headers["authorization"] = "AWS4-HMAC-SHA256 Credential=" + a.AccessKeyID + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + signature
	return headers
}

// ObjectURL is the path-style URL of a key under the target's prefix, each segment encoded.
func ObjectURL(t Target, key string) (*url.URL, error) {
	var segs []string
	segs = append(segs, t.Bucket)
	if t.Prefix != "" {
		segs = append(segs, strings.Split(t.Prefix, "/")...)
	}
	segs = append(segs, strings.Split(key, "/")...)
	for i, s := range segs {
		segs[i] = uriEncode(s)
	}
	return url.Parse(t.Endpoint + "/" + strings.Join(segs, "/"))
}

var s3Code = regexp.MustCompile(`<Code>([^<]*)</Code>`)

// PutObject uploads one object. A failure names the HTTP status and S3's error code.
func PutObject(ctx context.Context, hc *http.Client, t Target, key string, body []byte, contentType string, now time.Time) error {
	u, err := ObjectURL(t, key)
	if err != nil {
		return fmt.Errorf("PUT %s/%s: %w", t.Describe(), key, err)
	}
	headers := SignS3(SignInput{
		Method: http.MethodPut, URL: u, Region: t.Region, AccessKeyID: t.AccessKeyID, SecretAccessKey: t.SecretAccessKey,
		PayloadHash: sha256Hex(body), Headers: map[string]string{"content-type": contentType}, Now: now,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("PUT %s/%s: %w", t.Describe(), key, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("PUT %s/%s: %w", t.Describe(), key, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	text, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	msg := fmt.Sprintf("PUT %s/%s: HTTP %d", t.Describe(), key, resp.StatusCode)
	if m := s3Code.FindSubmatch(text); m != nil {
		msg += " " + string(m[1])
	}
	return fmt.Errorf("%s", msg)
}
