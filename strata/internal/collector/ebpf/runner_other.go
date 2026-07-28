//go:build !linux

// non-Linux 平台 stub: trace 子命令在非 Linux 上诚实拒绝
package ebpf

import (
	"errors"
	"time"
)

type RunOpts struct {
	OutputDir string
	Duration  time.Duration
	Events    []string
	Quiet     bool
	MaxEvents int
}

type RunReport struct {
	StartedUTC string         `json:"started_utc,omitempty"`
	EndedUTC   string         `json:"ended_utc,omitempty"`
	Duration   string         `json:"duration,omitempty"`
	Events     []string       `json:"events_enabled,omitempty"`
	Counts     map[string]int `json:"counts,omitempty"`
	TotalBytes int            `json:"total_bytes_jsonl,omitempty"`
	Errors     []string       `json:"errors,omitempty"`
}

func Run(opts *RunOpts) (*RunReport, error) {
	return nil, errors.New("strata trace 仅支持 Linux (eBPF 内核能力)")
}
