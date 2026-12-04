package cvelistv5

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/bgriddaluru/gocve/pkg/models"
)

const queryVulnerabilityURL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"

func (c *Client) GetVulnerability(ctx context.Context, vulnID string) (models.OSV, error) {
	if err := models.ValidateCVEID(vulnID); err != nil {
		return models.OSV{}, err
	}
	// Shared caches must not mix CVE List records with OSV.dev records.
	cacheKey := "cvelistv5:" + vulnID
	if vuln, ok := c.Cache.GetVulnerability(cacheKey); ok {
		return vuln, nil
	}
	parts := strings.Split(vulnID, "-")
	year, number := parts[1], parts[2]
	bucket := number[:len(number)-3] + "xxx"
	url := queryVulnerabilityURL + year + "/" + bucket + "/" + vulnID + ".json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return models.OSV{}, fmt.Errorf("create CVE List request for %s: %w", vulnID, err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return models.OSV{}, fmt.Errorf("fetch CVE List record %s: %w", vulnID, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return models.OSV{}, fmt.Errorf("failed to get vulnerability details for %s: %s", vulnID, resp.Status)
	}
	var record models.CVE
	if err := json.NewDecoder(resp.Body).Decode(&record); err != nil {
		return models.OSV{}, fmt.Errorf("decode CVE List record %s: %w", vulnID, err)
	}
	if record.CVEMetadata.CVEID != vulnID {
		return models.OSV{}, fmt.Errorf("CVE List record ID %q does not match requested ID %q", record.CVEMetadata.CVEID, vulnID)
	}
	vuln, err := record.ToOSV()
	if err != nil {
		return models.OSV{}, fmt.Errorf("convert CVE List record %s: %w", vulnID, err)
	}
	c.Cache.SetVulnerability(cacheKey, vuln)
	return vuln, nil
}
