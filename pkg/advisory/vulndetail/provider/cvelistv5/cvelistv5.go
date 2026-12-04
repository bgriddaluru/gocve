package cvelistv5

import (
	"net/http"

	"github.com/bgriddaluru/gocve/pkg/utils/logger"
)

type Client struct {
	httpClient *http.Client
	logger     *logger.Logger
}

func NewClient(logger *logger.Logger) *Client {
	return &Client{
		httpClient: &http.Client{},
		logger:     logger,
	}
}
