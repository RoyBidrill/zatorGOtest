package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"
)

func ifacesRestartVal(noRestart bool) string {
	if noRestart {
		return "0"
	}
	return "1"
}

func cmdIfaces(args []string, stdout, stderr io.Writer) int {
	sub := "status"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	s, err := menuServer()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	switch sub {
	case "status":
		res, err := s.CLISetting(ctx, "ifaces")
		return menuResult(stdout, stderr, res, err)
	case "redetect", "auto":
		fs := flag.NewFlagSet("ifaces redetect", flag.ContinueOnError)
		fs.SetOutput(stderr)
		noRestart := fs.Bool("no-restart", false, "не перезапускать службу после изменения")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		res, err := s.CLISetSetting(ctx, "ifaces", map[string]string{
			"action":  "redetect",
			"restart": ifacesRestartVal(*noRestart),
		})
		return menuResult(stdout, stderr, res, err)
	case "set":
		fs := flag.NewFlagSet("ifaces set", flag.ContinueOnError)
		fs.SetOutput(stderr)
		lan := fs.String("lan", "", "интерфейс(ы) IFACE_LAN")
		wan := fs.String("wan", "", "интерфейс(ы) IFACE_WAN (через пробел для multi-WAN)")
		wan6 := fs.String("wan6", "", "интерфейс(ы) IFACE_WAN6")
		clearWAN6 := fs.Bool("clear-wan6", false, "очистить IFACE_WAN6")
		noRestart := fs.Bool("no-restart", false, "не перезапускать службу после изменения")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if strings.TrimSpace(*lan) == "" || strings.TrimSpace(*wan) == "" {
			fmt.Fprintln(stderr, `использование: zator ifaces set --lan <lan> --wan "<w1 w2>" [--wan6 "<w6>"] [--clear-wan6] [--no-restart]`)
			return 2
		}
		vals := map[string]string{
			"action":  "set",
			"lan":     strings.TrimSpace(*lan),
			"wan":     strings.TrimSpace(*wan),
			"restart": ifacesRestartVal(*noRestart),
		}
		if strings.TrimSpace(*wan6) != "" {
			vals["wan6"] = strings.TrimSpace(*wan6)
		} else if *clearWAN6 {
			vals["wan6_clear"] = "1"
		}
		res, err := s.CLISetSetting(ctx, "ifaces", vals)
		return menuResult(stdout, stderr, res, err)
	case "bindfix":
		noRestart := false
		var val string
		for _, a := range rest {
			switch a {
			case "--no-restart", "-no-restart":
				noRestart = true
			default:
				if strings.HasPrefix(a, "-") {
					fmt.Fprintf(stderr, "неизвестный флаг %q\n", a)
					return 2
				}
				if val != "" {
					fmt.Fprintln(stderr, "использование: zator ifaces bindfix [auto|1|0] [--no-restart]")
					return 2
				}
				val = a
			}
		}
		if val == "" {
			res, err := s.CLISetting(ctx, "keenetic_bindfix")
			return menuResult(stdout, stderr, res, err)
		}
		res, err := s.CLISetSetting(ctx, "keenetic_bindfix", map[string]string{
			"value":   val,
			"restart": ifacesRestartVal(noRestart),
		})
		return menuResult(stdout, stderr, res, err)
	default:
		fmt.Fprintln(stderr, "использование: zator ifaces [status|redetect|set|bindfix]")
		return 2
	}
}

func menuIfaces(r *bufio.Reader, out, errw io.Writer) int {
	for {
		s, err := menuServer()
		if err != nil {
			fmt.Fprintln(errw, err)
			return 1
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		raw, err := s.CLISetting(ctx, "ifaces")
		cancel()
		if err != nil {
			fmt.Fprintln(errw, err)
			return 1
		}
		b, _ := json.Marshal(raw)
		var st struct {
			WAN       string `json:"wan"`
			LAN       string `json:"lan"`
			WAN6      string `json:"wan6"`
			Keenetic  bool   `json:"keenetic"`
			Suggested struct {
				WAN    string `json:"wan"`
				WAN6   string `json:"wan6"`
				LAN    string `json:"lan"`
				Source string `json:"source"`
			} `json:"suggested"`
			Available []struct {
				Name string `json:"name"`
				Kind string `json:"kind"`
				Up   bool   `json:"up"`
			} `json:"available"`
			Bindfix struct {
				Mode      string `json:"mode"`
				Effective bool   `json:"effective"`
				Reason    string `json:"reason"`
			} `json:"bindfix"`
		}
		_ = json.Unmarshal(b, &st)

		fmt.Fprintf(out, "Текущие:   LAN=%q  WAN=%q  WAN6=%q\n", st.LAN, st.WAN, st.WAN6)
		fmt.Fprintf(out, "Найдены:   LAN=%q  WAN=%q  WAN6=%q (%s)\n", st.Suggested.LAN, st.Suggested.WAN, st.Suggested.WAN6, st.Suggested.Source)
		if len(st.Available) > 0 {
			var names []string
			for _, a := range st.Available {
				mark := "down"
				if a.Up {
					mark = "up"
				}
				names = append(names, fmt.Sprintf("%s(%s)", a.Name, mark))
			}
			fmt.Fprintf(out, "Доступны:  %s\n", strings.Join(names, ", "))
		}
		effStr := "выкл"
		if st.Bindfix.Effective {
			effStr = "вкл"
		}
		fmt.Fprintf(out, "Bind-fix:  режим=%s (сейчас: %s — %s)\n", st.Bindfix.Mode, effStr, st.Bindfix.Reason)
		fmt.Fprintln(out, " 1. Переопределить автоматически (redetect)")
		fmt.Fprintln(out, " 2. Задать вручную (multi-WAN через пробел)")
		fmt.Fprintln(out, " 3. Изменить Keenetic PBR bind-fix (auto / 1 / 0)")
		fmt.Fprintln(out, " 0. Назад")
		ch, e := menuRead(r, out, "Выбор: ")
		if e != nil || ch == "0" {
			return menuBack
		}
		ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Minute)
		switch ch {
		case "1":
			res, err := s.CLISetSetting(ctx2, "ifaces", map[string]string{"action": "redetect", "restart": "1"})
			menuResult(out, errw, res, err)
		case "2":
			lanIn, e1 := menuRead(r, out, fmt.Sprintf("IFACE_LAN [%s]: ", st.LAN))
			if e1 != nil {
				cancel2()
				return menuBack
			}
			if strings.TrimSpace(lanIn) == "" {
				lanIn = st.LAN
			}
			wanIn, e2 := menuRead(r, out, fmt.Sprintf("IFACE_WAN [%s]: ", st.WAN))
			if e2 != nil {
				cancel2()
				return menuBack
			}
			if strings.TrimSpace(wanIn) == "" {
				wanIn = st.WAN
			}
			wan6In, e3 := menuRead(r, out, fmt.Sprintf("IFACE_WAN6 [%s, '-' очистить]: ", st.WAN6))
			if e3 != nil {
				cancel2()
				return menuBack
			}
			vals := map[string]string{
				"action":  "set",
				"lan":     strings.TrimSpace(lanIn),
				"wan":     strings.TrimSpace(wanIn),
				"restart": "1",
			}
			trimmed6 := strings.TrimSpace(wan6In)
			if trimmed6 == "-" || strings.EqualFold(trimmed6, "clear") {
				vals["wan6_clear"] = "1"
			} else if trimmed6 != "" {
				vals["wan6"] = trimmed6
			}
			res, err := s.CLISetSetting(ctx2, "ifaces", vals)
			menuResult(out, errw, res, err)
		case "3":
			modeIn, e1 := menuRead(r, out, "Режим Z2R_KEENETIC_BINDFIX (auto/1/0): ")
			if e1 != nil {
				cancel2()
				return menuBack
			}
			if strings.TrimSpace(modeIn) == "" {
				cancel2()
				continue
			}
			res, err := s.CLISetSetting(ctx2, "keenetic_bindfix", map[string]string{
				"value":   strings.TrimSpace(modeIn),
				"restart": "1",
			})
			menuResult(out, errw, res, err)
		default:
			fmt.Fprintln(errw, "Некорректный выбор.")
		}
		cancel2()
	}
}
