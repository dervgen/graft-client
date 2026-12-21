//go:build !linux

package telemetry

import "bytes"

func renderProcessMetrics(_ *bytes.Buffer) {}
