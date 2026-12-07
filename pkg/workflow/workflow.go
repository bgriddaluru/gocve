package workflow

import (
	"context"

	"github.com/bgriddaluru/gocve/pkg/advisory"
	"github.com/bgriddaluru/gocve/pkg/cache"
	"github.com/bgriddaluru/gocve/pkg/gomanifest"
	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/utils/logger"
)

type Workflow struct {
	runGo          func(context.Context, *logger.Logger, string, ...string) ([]byte, error)
	advisoryClient *advisory.Advisory
	manifestClient *gomanifest.Client
	cache          *cache.Cache
	logger         *logger.Logger
	config         models.Config
	report         *models.Report
}

func NewWorkflow(config models.Config) *Workflow {
	cache := cache.NewCache()
	logger := logger.NewLogger(config.Debug)
	report := models.New(config.Command)
	return &Workflow{
		advisoryClient: advisory.New("osv", cache, logger, config),
		manifestClient: gomanifest.New(logger),
		cache:          cache,
		logger:         logger,
		config:         config,
		report:         &report,
	}
}

func (w *Workflow) GetReport() *models.Report {
	return w.report
}
