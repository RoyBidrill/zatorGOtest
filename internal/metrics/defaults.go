package metrics

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/AloofLibra/zator/internal/platform"
)

const (
	// LowMemMetricsThreshold — порог RAM (128 MiB), ниже которого мониторинг выключен по умолчанию.
	LowMemMetricsThreshold = 128 << 20

	defaultIntervalNormal = 3
	defaultIntervalLowEnd = 5
)

// ComputeDefaultMode выбирает безопасный режим по умолчанию с учётом RAM и архитектуры.
func ComputeDefaultMode(meminfo []byte, arch platform.Arch) string {
	if isLowEndHardware(meminfo, arch) {
		return ModeOff
	}
	return ModeBasic
}

// ComputeDefaultInterval выбирает рекомендуемый период опроса (в секундах).
func ComputeDefaultInterval(meminfo []byte, arch platform.Arch) int {
	if isLowEndHardware(meminfo, arch) {
		return defaultIntervalLowEnd
	}
	return defaultIntervalNormal
}

// ResolveEffectiveMode возвращает фактический режим с учётом адаптивного дефолта.
func ResolveEffectiveMode(configured, defaultMode string) string {
	switch strings.ToLower(strings.TrimSpace(configured)) {
	case ModeOff:
		return ModeOff
	case ModeBasic:
		return ModeBasic
	case ModeFull:
		return ModeFull
	default:
		if defaultMode == ModeOff || defaultMode == ModeFull {
			return defaultMode
		}
		return ModeBasic
	}
}

// ResolveEffectiveInterval возвращает фактический интервал опроса в секундах.
func ResolveEffectiveInterval(configured, defaultInterval int) int {
	switch configured {
	case 2, 3, 5, 10:
		return configured
	default:
		switch defaultInterval {
		case 2, 3, 5, 10:
			return defaultInterval
		default:
			return defaultIntervalNormal
		}
	}
}

func isLowEndHardware(meminfo []byte, arch platform.Arch) bool {
	switch arch {
	case platform.ArchMIPS, platform.ArchMIPSEL, platform.ArchLexra:
		return true
	}
	if total := parseMemTotalBytes(meminfo); total > 0 && total <= LowMemMetricsThreshold {
		return true
	}
	return false
}

func parseMemTotalBytes(meminfo []byte) uint64 {
	for _, line := range strings.Split(string(meminfo), "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || kb == 0 {
			return 0
		}
		return kb * 1024
	}
	return 0
}

func readProcMeminfo(procRoot string) []byte {
	if procRoot == "" {
		procRoot = "/proc"
	}
	data, err := os.ReadFile(filepath.Join(procRoot, "meminfo"))
	if err != nil {
		return nil
	}
	return data
}
