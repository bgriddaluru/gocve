package govulndb

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"

	"github.com/bgriddaluru/gocve/pkg/models"
)

const queryVulnerabilityURL = "https://vuln.go.dev/ID/"

var goIDPattern = regexp.MustCompile(`^GO-[0-9]{4}-[0-9]{4,}$`)

func (c *Client) GetVulnerability(ctx context.Context, vulnID string) (models.OSV, error) {
	if !goIDPattern.MatchString(vulnID) {
		return models.OSV{}, fmt.Errorf("invalid Go vulnerability ID %q", vulnID)
	}
	cacheKey := "govulndb:" + vulnID
	if vuln, ok := c.Cache.GetVulnerability(cacheKey); ok {
		return vuln, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, queryVulnerabilityURL+vulnID+".json", nil)
	if err != nil {
		return models.OSV{}, fmt.Errorf("create Go vulnerability database request for %s: %w", vulnID, err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return models.OSV{}, fmt.Errorf("fetch Go vulnerability record %s: %w", vulnID, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return models.OSV{}, fmt.Errorf("failed to get vulnerability details for %s: %s", vulnID, resp.Status)
	}
	var record struct {
		models.OSV
		Withdrawn string `json:"withdrawn"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&record); err != nil {
		return models.OSV{}, fmt.Errorf("decode Go vulnerability record %s: %w", vulnID, err)
	}
	if record.ID != vulnID {
		return models.OSV{}, fmt.Errorf("Go vulnerability record ID %q does not match requested ID %q", record.ID, vulnID)
	}
	if record.Withdrawn != "" {
		return models.OSV{}, fmt.Errorf("Go vulnerability record %s was withdrawn at %s", vulnID, record.Withdrawn)
	}
	c.Cache.SetVulnerability(cacheKey, record.OSV)
	return record.OSV, nil
}
