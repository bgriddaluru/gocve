package vulndetail

import (
	"context"

	"github.com/bgriddaluru/gocve/pkg/advisory/vulndetail/provider/osvdev"
	"github.com/bgriddaluru/gocve/pkg/cache"
	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/utils/logger"
)

type Provider interface {
	GetVulnerability(context.Context, string) (models.OSV, error)
}

type VulnerabilityDetail struct {
	config   models.Config
	cache    *cache.Cache
	logger   *logger.Logger
	provider Provider
}

func New(config models.Config, cache *cache.Cache, logger *logger.Logger) *VulnerabilityDetail {
	provider := osvdev.NewClient(logger, cache)
	return &VulnerabilityDetail{
		config:   config,
		cache:    cache,
		logger:   logger,
		provider: provider,
	}
}

func (vd *VulnerabilityDetail) GetVulnerability(ctx context.Context, id string) (models.OSV, error) {
	return vd.provider.GetVulnerability(ctx, id)
}
