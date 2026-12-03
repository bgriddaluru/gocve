package table

import (
	"github.com/bgriddaluru/gocve/pkg/models"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

func PrintPackageVulnerabilities(modVulns []*models.ModuleVulnerabilities) {
	t := table.NewWriter()
	t.SetColumnConfigs([]table.ColumnConfig{
		{Number: 1, AutoMerge: true},
		{Number: 2, AutoMerge: true},
		{Number: 3, AutoMerge: true},
		{Number: 4, AutoMerge: true},
		{Number: 5, AutoMerge: true},
	})

	style := table.StyleDefault
	style.Color.Header = text.Colors{text.FgHiCyan, text.Bold}
	style.Color.Row = text.Colors{text.FgWhite}
	style.Color.RowAlternate = style.Color.Row
	style.Box = table.StyleBoxRounded
	style.Options.SeparateRows = true
	t.SetStyle(style)

	t.AppendHeader(table.Row{"CVE", "Severity", "Module", "Installed", "Fixed"})
	for _, mv := range modVulns {
		for _, vulnDetail := range mv.Vulnerabilities {
			t.AppendRow(table.Row{vulnDetail.ID, vulnDetail.Assessment.Severity, mv.Name, mv.Version, vulnDetail.Assessment.FixedVersion})
		}

	}
	print(t.Render())
	println()
}
