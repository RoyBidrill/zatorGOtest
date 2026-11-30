package app

import (
	"fmt"
	"strings"

	"github.com/AloofLibra/zator/internal/config"
	"github.com/AloofLibra/zator/internal/netiface"
	"github.com/AloofLibra/zator/internal/platform"
)

// ensureNetworkIfaces проставляет IFACE_LAN/WAN по default-route и bridge.
// На Keenetic/Netcraze объединяет текущий IFACE_WAN с автоопределёнными uplink-ами
// (без сужения ручных интерфейсов) и пишет IFACE_WAN6 только при наличии IPv6 default route.
// На OpenWrt переменные IFACE_* не используются firewall-ом — пропуск.
func (a *App) ensureNetworkIfaces(cfg *config.Config) (changed bool, err error) {
	if cfg == nil || a.Platform.Kind == platform.KindOpenWRT {
		return false, nil
	}
	det := a.ifaceDetector()
	if a.Platform.IsKeeneticFamily() {
		return a.ensureKeeneticIfaces(cfg, det)
	}
	if !cfg.NeedsIfaceAutodetect() {
		return false, nil
	}
	wan4, wan6, lan, _, err := det.DetectWANLANEx()
	if err != nil {
		return false, err
	}
	if wan4 == "" || lan == "" {
		return false, fmt.Errorf("автоопределение интерфейсов неполное: WAN=%q LAN=%q", wan4, lan)
	}
	if err := cfg.SetWANIfaces(lan, wan4, wan6); err != nil {
		return false, err
	}
	return true, nil
}

func (a *App) ensureKeeneticIfaces(cfg *config.Config, det netiface.Detector) (bool, error) {
	curLAN, _ := cfg.GetIface(config.IfaceLAN)
	curWAN, _ := cfg.GetIface(config.IfaceWAN)
	curWAN6, _ := cfg.GetIface(config.IfaceWAN6)

	isTemplatePair := (curLAN == "eth0" && curWAN == "eth1") || (curLAN == "eth1" && curWAN == "eth0")
	effLAN := ""
	if !isTemplatePair {
		effLAN = netiface.MergeWAN(curLAN, "")
	}
	effWAN := ""
	if !isTemplatePair {
		effWAN = netiface.MergeWAN(curWAN, "")
	}
	effWAN6 := netiface.MergeWAN(curWAN6, "")

	autoWAN4, autoWAN6, autoLAN, _, detErr := det.DetectWANLANEx()
	if detErr != nil || autoWAN4 == "" {
		if !cfg.NeedsIfaceAutodetect() {
			return false, nil
		}
		if detErr != nil {
			return false, detErr
		}
		return false, fmt.Errorf("автоопределение интерфейсов неполное: WAN=%q LAN=%q", autoWAN4, autoLAN)
	}

	targetLAN := effLAN
	if targetLAN == "" {
		targetLAN = strings.TrimSpace(autoLAN)
	}
	targetWAN := netiface.MergeWAN(effWAN, autoWAN4)
	if targetWAN == "" || targetLAN == "" {
		if !cfg.NeedsIfaceAutodetect() {
			return false, nil
		}
		return false, fmt.Errorf("автоопределение интерфейсов неполное: WAN=%q LAN=%q", targetWAN, targetLAN)
	}
	targetWAN6 := effWAN6
	if autoWAN6 != "" {
		targetWAN6 = netiface.MergeWAN(effWAN6, autoWAN6)
	}

	changed := false
	if targetLAN != curLAN {
		if err := cfg.SetIface(config.IfaceLAN, targetLAN); err != nil {
			return false, err
		}
		changed = true
	}
	if targetWAN != curWAN {
		if err := cfg.SetIface(config.IfaceWAN, targetWAN); err != nil {
			return false, err
		}
		changed = true
	}
	if targetWAN6 != "" && targetWAN6 != curWAN6 {
		if err := cfg.SetIface(config.IfaceWAN6, targetWAN6); err != nil {
			return false, err
		}
		changed = true
	}
	return changed, nil
}

func (a *App) isRouterHost() bool {
	return a.Platform.Kind == platform.KindOpenWRT || a.Platform.Kind == platform.KindEntware
}
