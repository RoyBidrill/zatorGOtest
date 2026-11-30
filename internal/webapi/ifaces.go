package webapi

import (
	"net/http"
	"strings"

	"github.com/AloofLibra/zator/internal/config"
	"github.com/AloofLibra/zator/internal/netiface"
)

func (s *Server) ifaceDetector() netiface.Detector {
	if s.app != nil && s.app.IfaceDetector != nil {
		return *s.app.IfaceDetector
	}
	return netiface.Detector{}
}

func nonEmptyFields(v string) []string {
	fields := strings.Fields(v)
	if fields == nil {
		return []string{}
	}
	return fields
}

// ifacesPayload — GET settings?setting=ifaces.
func (s *Server) ifacesPayload(cfg *config.Config) map[string]any {
	d := s.ifaceDetector()
	list, _ := d.List()
	sugWAN, sugWAN6, sugLAN, src, _ := d.DetectWANLANEx()
	wan, _ := cfg.GetIface(config.IfaceWAN)
	lan, _ := cfg.GetIface(config.IfaceLAN)
	wan6, _ := cfg.GetIface(config.IfaceWAN6)
	keenetic := s.app != nil && s.app.Platform.IsKeeneticFamily()
	bindfix := netiface.EvalBindfix(cfg.KeeneticBindfixMode(), wan, d.HasPBRFwmarkRules())
	needsDetect := cfg == nil || cfg.NeedsIfaceAutodetect()

	avail := make([]map[string]any, 0, len(list))
	for _, i := range list {
		avail = append(avail, map[string]any{
			"name": i.Name, "up": i.Up, "addrs": i.Addrs, "kind": i.Kind,
		})
	}
	return map[string]any{
		"wan":       wan,
		"lan":       lan,
		"wan6":      wan6,
		"wan_list":  nonEmptyFields(wan),
		"wan6_list": nonEmptyFields(wan6),
		"suggested": map[string]any{
			"wan":       sugWAN,
			"wan6":      sugWAN6,
			"lan":       sugLAN,
			"wan_list":  nonEmptyFields(sugWAN),
			"wan6_list": nonEmptyFields(sugWAN6),
			"source":    src,
		},
		"available":        avail,
		"needs_autodetect": needsDetect,
		"keenetic":         keenetic,
		"bindfix":          bindfix,
	}
}

func (s *Server) postIfaces(r *http.Request, p params) (map[string]any, error) {
	action := strings.ToLower(strings.TrimSpace(p.Get("action")))
	if action == "" {
		action = "set"
	}
	d := s.ifaceDetector()
	keenetic := s.app != nil && s.app.Platform.IsKeeneticFamily()

	switch action {
	case "redetect", "auto":
		autoWAN, autoWAN6, autoLAN, _, err := d.DetectWANLANEx()
		if err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось определить интерфейсы: "+err.Error())
		}
		if autoWAN == "" || autoLAN == "" {
			return nil, errf(http.StatusConflict, "Автоопределение неполное (WAN="+autoWAN+" LAN="+autoLAN+"). Задайте вручную.")
		}
		if err := s.editConfigs(func(c *config.Config) error {
			lan, wan, wan6 := autoLAN, autoWAN, autoWAN6
			if keenetic {
				curLAN, _ := c.GetIface(config.IfaceLAN)
				curWAN, _ := c.GetIface(config.IfaceWAN)
				curWAN6, _ := c.GetIface(config.IfaceWAN6)
				isTemplate := (curLAN == "eth0" && curWAN == "eth1") || (curLAN == "eth1" && curWAN == "eth0")
				effWAN := ""
				if !isTemplate {
					effWAN = netiface.MergeWAN(curWAN, "")
				}
				effWAN6 := netiface.MergeWAN(curWAN6, "")
				wan = netiface.MergeWAN(effWAN, autoWAN)
				if autoWAN6 != "" {
					wan6 = netiface.MergeWAN(effWAN6, autoWAN6)
				} else {
					wan6 = ""
				}
			}
			return c.SetWANIfaces(lan, wan, wan6)
		}); err != nil {
			return nil, err
		}

	case "set":
		lan := strings.TrimSpace(p.Get("lan"))
		if lan == "" {
			lan = strings.TrimSpace(p.Get("iface_lan"))
		}
		wan := strings.TrimSpace(p.Get("wan"))
		if wan == "" {
			wan = strings.TrimSpace(p.Get("iface_wan"))
		}
		hasWan6Key := p.Has("wan6") || p.Has("iface_wan6")
		wan6 := strings.TrimSpace(p.Get("wan6"))
		if !p.Has("wan6") && p.Has("iface_wan6") {
			wan6 = strings.TrimSpace(p.Get("iface_wan6"))
		}
		lan = netiface.NormalizeList(lan)
		wan = netiface.NormalizeList(wan)
		wan6 = netiface.NormalizeList(wan6)
		clearWAN6 := wan6 == "" && (p.Get("wan6_clear") == "1" || hasWan6Key)

		if lan == "" || wan == "" {
			return nil, errf(http.StatusBadRequest, "Укажите lan и wan")
		}
		for _, tok := range append(append(strings.Fields(lan), strings.Fields(wan)...), strings.Fields(wan6)...) {
			if netiface.IsPlaceholder(tok) {
				return nil, errf(http.StatusBadRequest, "Некорректный интерфейс: "+tok)
			}
		}
		if !netiface.ValidList(lan) || !netiface.ValidList(wan) || (wan6 != "" && !netiface.ValidList(wan6)) {
			return nil, errf(http.StatusBadRequest, "Некорректное имя интерфейса")
		}
		if err := s.editConfigs(func(c *config.Config) error {
			if err := c.SetWANIfaces(lan, wan, wan6); err != nil {
				return err
			}
			if clearWAN6 {
				return c.UnsetIface(config.IfaceWAN6)
			}
			return nil
		}); err != nil {
			return nil, err
		}

	default:
		return nil, errf(http.StatusBadRequest, "Некорректное действие: "+action)
	}

	cfg, _ := s.readConfig()
	out := s.ifacesPayload(cfg)
	out["ok"] = true
	out["restarted"] = s.maybeRestart(r.Context(), p)
	out["restart_required"] = true
	return out, nil
}

func (s *Server) keeneticBindfixPayload(cfg *config.Config) map[string]any {
	d := s.ifaceDetector()
	wan, _ := cfg.GetIface(config.IfaceWAN)
	st := netiface.EvalBindfix(cfg.KeeneticBindfixMode(), wan, d.HasPBRFwmarkRules())
	keenetic := s.app != nil && s.app.Platform.IsKeeneticFamily()
	return map[string]any{
		"mode":      st.Mode,
		"value":     st.Mode,
		"state":     st.Mode,
		"effective": st.Effective,
		"reason":    st.Reason,
		"wan_count": st.WANCount,
		"pbr_rules": st.PBRRules,
		"keenetic":  keenetic,
	}
}

func (s *Server) postKeeneticBindfix(r *http.Request, p params) (map[string]any, error) {
	raw := strings.TrimSpace(p.Get("value"))
	if raw == "" {
		raw = strings.TrimSpace(p.Get("mode"))
	}
	norm, ok := config.NormalizeKeeneticBindfix(raw)
	if !ok {
		return nil, errf(http.StatusBadRequest, "Некорректное значение bind-fix (auto|1|0)")
	}
	if err := s.editConfigs(func(c *config.Config) error {
		return c.SetKeeneticBindfix(norm)
	}); err != nil {
		return nil, err
	}
	if s.app != nil {
		_, _ = s.app.SyncKeeneticInit()
	}
	cfg, _ := s.readConfig()
	out := s.keeneticBindfixPayload(cfg)
	out["ok"] = true
	out["restarted"] = s.maybeRestart(r.Context(), p)
	out["restart_required"] = true
	return out, nil
}
