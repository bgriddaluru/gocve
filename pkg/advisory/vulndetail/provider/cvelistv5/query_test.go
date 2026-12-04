package cvelistv5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/bgriddaluru/gocve/pkg/cache"
	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/utils/logger"
)

func TestGetVulnerability(t *testing.T) {
	for _, tt := range []struct {
		id     string
		bucket string
	}{
		{"CVE-2014-0160", "0xxx"},
		{"CVE-2023-39325", "39xxx"},
		{"CVE-2026-123456", "123xxx"},
	} {
		t.Run(tt.id, func(t *testing.T) {
			client := NewClient(logger.NewLogger(false), cache.NewCache())
			client.Cache.SetVulnerability(tt.id, models.OSV{ID: "different-provider-record"})
			requests := 0
			type contextKey struct{}
			ctx := context.WithValue(context.Background(), contextKey{}, "request-context")
			client.httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				requests++
				wantURL := queryVulnerabilityURL + strings.Split(tt.id, "-")[1] + "/" + tt.bucket + "/" + tt.id + ".json"
				if req.Method != http.MethodGet || req.URL.String() != wantURL {
					t.Fatalf("request = %s %s; want GET %s", req.Method, req.URL, wantURL)
				}
				if req.Context().Value(contextKey{}) != "request-context" {
					t.Fatal("request did not preserve caller context")
				}
				return response(http.StatusOK, publishedRecord(tt.id)), nil
			})
			got, err := client.GetVulnerability(ctx, tt.id)
			if err != nil {
				t.Fatal(err)
			}
			want := models.OSV{
				ID: tt.id, Aliases: []string{"GO-2023-2102"},
				Severity: []models.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}},
				Affected: []models.AffectedPackage{{
					Package: &models.VulnerabilityPackage{Ecosystem: "Go", Name: "golang.org/x/net/http2"},
					Ranges: []models.AffectedRange{{
						Type: "SEMVER", Events: []models.RangeEvent{{Introduced: "0"}, {Limit: "0.17.0"}},
					}},
				}},
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("GetVulnerability() = %#v; want %#v", got, want)
			}
			cached, err := client.GetVulnerability(ctx, tt.id)
			if err != nil || !reflect.DeepEqual(cached, want) || requests != 1 {
				t.Fatalf("cache lookup = %#v, %v; requests = %d", cached, err, requests)
			}
			if other, _ := client.Cache.GetVulnerability(tt.id); other.ID != "different-provider-record" {
				t.Fatal("CVE List lookup overwrote another provider's cache")
			}
		})
	}
}

func TestGetVulnerabilityInvalidID(t *testing.T) {
	client := NewClient(logger.NewLogger(false), cache.NewCache())
	client.httpClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid CVE ID triggered a request")
		return nil, nil
	})
	for _, id := range []string{"", "GO-2023-2102", "CVE-2023-123", "CVE-2023-1234/../../other", "CVE-2023-12345678901234567890"} {
		t.Run(id, func(t *testing.T) {
			got, err := client.GetVulnerability(context.Background(), id)
			if err == nil || !strings.Contains(err.Error(), "invalid CVE ID") || !reflect.DeepEqual(got, models.OSV{}) {
				t.Fatalf("GetVulnerability(%q) = %#v, %v; want invalid-ID error", id, got, err)
			}
		})
	}
}

func TestGetVulnerabilityErrors(t *testing.T) {
	const id = "CVE-2023-39325"
	networkError := errors.New("network unavailable")
	for _, tt := range []struct {
		name   string
		status int
		body   string
		err    error
		match  string
	}{
		{"missing record", http.StatusNotFound, "", nil, "404 Not Found"},
		{"rate limit", http.StatusTooManyRequests, "", nil, "429 Too Many Requests"},
		{"server error", http.StatusInternalServerError, "", nil, "500 Internal Server Error"},
		{"invalid JSON", http.StatusOK, "{", nil, "decode CVE List record"},
		{"mismatched ID", http.StatusOK, publishedRecord("CVE-2023-39326"), nil, "does not match"},
		{"rejected record", http.StatusOK, strings.Replace(publishedRecord(id), "PUBLISHED", "REJECTED", 1), nil, "not PUBLISHED"},
		{"unsupported versions", http.StatusOK, strings.Replace(publishedRecord(id), `"semver"`, `"custom"`, 1), nil, "unsupported version type"},
		{"network failure", 0, "", networkError, "network unavailable"},
		{"canceled request", 0, "", context.Canceled, "context canceled"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := NewClient(logger.NewLogger(false), cache.NewCache())
			client.httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if tt.err != nil {
					return nil, tt.err
				}
				return response(tt.status, tt.body), nil
			})
			ctx := context.Background()
			if errors.Is(tt.err, context.Canceled) {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			got, err := client.GetVulnerability(ctx, id)
			if err == nil || !strings.Contains(err.Error(), tt.match) {
				t.Fatalf("error = %v; want %q", err, tt.match)
			}
			if tt.err != nil && !errors.Is(err, tt.err) {
				t.Fatalf("error %v does not wrap %v", err, tt.err)
			}
			if !reflect.DeepEqual(got, models.OSV{}) {
				t.Fatalf("failed lookup returned a partial record: %#v", got)
			}
			if _, ok := client.Cache.GetVulnerability("cvelistv5:" + id); ok {
				t.Fatal("failed lookup was cached")
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func response(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
	}
}

func publishedRecord(id string) string {
	return fmt.Sprintf(`{
		"cveMetadata": {"cveId": %q, "state": "PUBLISHED"},
		"containers": {"cna": {
			"affected": [{
				"collectionURL": "https://pkg.go.dev",
				"packageName": "golang.org/x/net/http2",
				"defaultStatus": "unaffected",
				"versions": [{"version": "0", "lessThan": "0.17.0", "status": "affected", "versionType": "semver"}]
			}],
			"metrics": [{"cvssV3_1": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}}],
			"references": [{"url": "https://pkg.go.dev/vuln/GO-2023-2102"}]
		}}
	}`, id)
}
