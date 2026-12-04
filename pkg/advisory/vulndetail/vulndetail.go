package vulndetail

import (
	"context"
	"errors"
	"strings"

	"github.com/bgriddaluru/gocve/pkg/advisory/vulndetail/provider/cvelistv5"
	"github.com/bgriddaluru/gocve/pkg/advisory/vulndetail/provider/govulndb"
	"github.com/bgriddaluru/gocve/pkg/advisory/vulndetail/provider/osvdev"
	"github.com/bgriddaluru/gocve/pkg/cache"
	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/utils/logger"
)

type Provider interface {
	GetVulnerability(context.Context, string) (models.OSV, error)
}

type VulnerabilityDetail struct {
	config            models.Config
	cache             *cache.Cache
	logger            *logger.Logger
	osvprovider       Provider
	cvelistv5provider Provider
	govulndbprovider  Provider
}

func New(config models.Config, cache *cache.Cache, logger *logger.Logger) *VulnerabilityDetail {
	provider := osvdev.NewClient(logger, cache)
	cvelistv5provider := cvelistv5.NewClient(logger, cache)
	govulndbprovider := govulndb.NewClient(logger, cache)
	return &VulnerabilityDetail{
		config:            config,
		cache:             cache,
		logger:            logger,
		osvprovider:       provider,
		cvelistv5provider: cvelistv5provider,
		govulndbprovider:  govulndbprovider,
	}
}

func (vd *VulnerabilityDetail) GetVulnerability(ctx context.Context, id string) (models.OSV, error) {

	if vuln, err := vd.osvprovider.GetVulnerability(ctx, id); err == nil {
		return vuln, nil
	}

	if strings.HasPrefix(id, "CVE-") {
		return vd.cvelistv5provider.GetVulnerability(ctx, id)
	} else if strings.HasPrefix(id, "GO-") {
		return vd.govulndbprovider.GetVulnerability(ctx, id)
	}

	return models.OSV{}, errors.New("Error fetching Vulnerability from all sources")
}
