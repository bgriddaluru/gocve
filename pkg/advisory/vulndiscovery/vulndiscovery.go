package vulndiscovery

import (
	"context"

	"github.com/bgriddaluru/gocve/pkg/advisory/vulndiscovery/provider/osvdev"
	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/utils/logger"
)

type Provider interface {
	DiscoverVulnerabilities(context.Context, []models.Module) ([]*models.ModuleVulnerabilities, error)
}

type VulnerabilityDiscovery struct {
	config   models.Config
	logger   *logger.Logger
	provider Provider
}

func New(config models.Config, logger *logger.Logger) *VulnerabilityDiscovery {
	provider := osvdev.NewClient(logger)
	return &VulnerabilityDiscovery{
		config:   config,
		logger:   logger,
		provider: provider,
	}
}

func (vd *VulnerabilityDiscovery) DiscoverVulnerabilities(ctx context.Context, modules []models.Module) ([]*models.ModuleVulnerabilities, error) {
	// Implement the logic to discover vulnerabilities here
	return vd.provider.DiscoverVulnerabilities(ctx, modules)
}
