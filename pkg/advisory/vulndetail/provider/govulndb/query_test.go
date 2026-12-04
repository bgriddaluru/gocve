package govulndb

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
	client := NewClient(logger.NewLogger(false), cache.NewCache())
	client.Cache.SetVulnerability("GO-2023-2102", models.OSV{ID: "different-provider-record"})
	requests := 0
	type contextKey struct{}
	ctx := context.WithValue(context.Background(), contextKey{}, "request-context")
	client.httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		if req.Method != http.MethodGet || req.URL.String() != "https://vuln.go.dev/ID/GO-2023-2102.json" {
			t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
		}
		if req.Context().Value(contextKey{}) != "request-context" {
			t.Fatal("request did not preserve caller context")
		}
		return response(http.StatusOK, vulnerabilityRecord), nil
	})
	got, err := client.GetVulnerability(ctx, "GO-2023-2102")
	if err != nil {
		t.Fatal(err)
	}
	want := models.OSV{
		SchemaVersion: "1.3.1",
		ID:            "GO-2023-2102",
		Aliases:       []string{"CVE-2023-39325", "GHSA-4374-p667-p6c8"},
		Affected: []models.AffectedPackage{
			{
				Package: &models.VulnerabilityPackage{Ecosystem: "Go", Name: "stdlib"},
				Ranges: []models.AffectedRange{{
					Type: "SEMVER", Events: []models.RangeEvent{
						{Introduced: "0"}, {Fixed: "1.20.10"}, {Introduced: "1.21.0-0"}, {Fixed: "1.21.3"},
					},
				}},
			},
			{
				Package: &models.VulnerabilityPackage{Ecosystem: "Go", Name: "golang.org/x/net"},
				Ranges: []models.AffectedRange{{
					Type: "SEMVER", Events: []models.RangeEvent{{Introduced: "0"}, {Fixed: "0.17.0"}},
				}},
			},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("GetVulnerability() = %#v; want %#v", got, want)
	}
	cached, err := client.GetVulnerability(ctx, "GO-2023-2102")
	if err != nil || !reflect.DeepEqual(cached, want) || requests != 1 {
		t.Fatalf("cache lookup = %#v, %v; requests = %d", cached, err, requests)
	}
	if other, _ := client.Cache.GetVulnerability("GO-2023-2102"); other.ID != "different-provider-record" {
		t.Fatal("Go database lookup overwrote another provider's cache")
	}
}

func TestGetVulnerabilityInvalidID(t *testing.T) {
	client := NewClient(logger.NewLogger(false), cache.NewCache())
	client.httpClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid ID triggered a request")
		return nil, nil
	})
	for _, id := range []string{"", "CVE-2023-39325", "go-2023-2102", "GO-2023-123", "GO-2023-2102/../other", "GO-2023-2102?query"} {
		t.Run(id, func(t *testing.T) {
			got, err := client.GetVulnerability(context.Background(), id)
			if err == nil || !strings.Contains(err.Error(), "invalid Go vulnerability ID") || !reflect.DeepEqual(got, models.OSV{}) {
				t.Fatalf("GetVulnerability(%q) = %#v, %v; want invalid-ID error", id, got, err)
			}
		})
	}
}

func TestGetVulnerabilityErrors(t *testing.T) {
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
		{"invalid JSON", http.StatusOK, "{", nil, "decode Go vulnerability record"},
		{"missing ID", http.StatusOK, `{}`, nil, "does not match"},
		{"mismatched ID", http.StatusOK, `{"id":"GO-2023-2103"}`, nil, "does not match"},
		{"withdrawn record", http.StatusOK, `{"id":"GO-2023-2102","withdrawn":"2026-01-01T00:00:00Z"}`, nil, "was withdrawn"},
		{"network failure", 0, "", networkError, "network unavailable"},
		{"canceled request", 0, "", context.Canceled, "context canceled"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := NewClient(logger.NewLogger(false), cache.NewCache())
			requests := 0
			client.httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				requests++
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
			got, err := client.GetVulnerability(ctx, "GO-2023-2102")
			if err == nil || !strings.Contains(err.Error(), tt.match) {
				t.Fatalf("error = %v; want %q", err, tt.match)
			}
			if tt.err != nil && !errors.Is(err, tt.err) {
				t.Fatalf("error %v does not wrap %v", err, tt.err)
			}
			if !reflect.DeepEqual(got, models.OSV{}) {
				t.Fatalf("failed lookup returned a partial record: %#v", got)
			}
			if _, ok := client.Cache.GetVulnerability("govulndb:GO-2023-2102"); ok {
				t.Fatal("failed lookup was cached")
			}
			client.httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				requests++
				return response(http.StatusOK, vulnerabilityRecord), nil
			})
			if _, err := client.GetVulnerability(context.Background(), "GO-2023-2102"); err != nil || requests != 2 {
				t.Fatalf("retry after failed lookup: error = %v; requests = %d", err, requests)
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

const vulnerabilityRecord = `{
	"schema_version": "1.3.1",
	"id": "GO-2023-2102",
	"aliases": ["CVE-2023-39325", "GHSA-4374-p667-p6c8"],
	"related": ["CVE-2023-44487"],
	"affected": [
		{
			"package": {"name": "stdlib", "ecosystem": "Go"},
			"ranges": [{"type": "SEMVER", "events": [
				{"introduced": "0"}, {"fixed": "1.20.10"},
				{"introduced": "1.21.0-0"}, {"fixed": "1.21.3"}
			]}],
			"ecosystem_specific": {"imports": [{"path": "net/http"}]}
		},
		{
			"package": {"name": "golang.org/x/net", "ecosystem": "Go"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.17.0"}]}],
			"ecosystem_specific": {"imports": [{"path": "golang.org/x/net/http2"}]}
		}
	],
	"database_specific": {"review_status": "REVIEWED"}
}`
