package models

type ReportRemediation struct {
	Skipped          bool   `json:"skipped,omitempty"`
	SkippedReason    string `json:"skipped_reason,omitempty"`
	RequestedVersion string `json:"requested_version"`
	ResolvedVersion  string `json:"resolved_version"`
}

type ReportModuleVulnerabilities struct {
	ModuleDir string `json:"module_dir"`
	ModuleVulnerabilities
	Remediation *ReportRemediation `json:"remediation,omitempty"`
}

type Report struct {
	SchemaVersion         int                           `json:"schema_version"`
	Command               string                        `json:"command"`
	Completed             bool                          `json:"completed"`
	ModuleVulnerabilities []ReportModuleVulnerabilities `json:"vulns"`
}

func New(command string) Report {
	return Report{
		SchemaVersion:         1,
		Command:               command,
		Completed:             false,
		ModuleVulnerabilities: []ReportModuleVulnerabilities{},
	}
}

func (r *Report) AddModuleVulnerabilities(moduleDir string, vulns []*ModuleVulnerabilities) {
	for _, v := range vulns {
		r.ModuleVulnerabilities = append(r.ModuleVulnerabilities, ReportModuleVulnerabilities{
			ModuleDir:             moduleDir,
			ModuleVulnerabilities: *v,
		})
	}
}

func (r *Report) AddModuleRemediationInfo(moduleDir string, modVuln *ModuleVulnerabilities, remediation *ReportRemediation) {
	isMatch := func(rmv ReportModuleVulnerabilities) bool {
		return rmv.ModuleDir == moduleDir && rmv.ModuleVulnerabilities.Module.Name == modVuln.Module.Name && rmv.ModuleVulnerabilities.Module.Version == modVuln.Module.Version
	}
	for i := range r.ModuleVulnerabilities {
		if isMatch(r.ModuleVulnerabilities[i]) {
			r.ModuleVulnerabilities[i].Remediation = remediation
			return
		}
	}
}
