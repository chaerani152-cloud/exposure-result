package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	EcoPlain = "plain"
	EcoWren  = "wren"
	EcoHeron = "heron"
	EcoCrane = "crane"
)

func validEcosystem(eco string) bool {
	return eco == EcoPlain || eco == EcoWren || eco == EcoHeron || eco == EcoCrane
}

type PkgKey struct {
	Ecosystem string
	Package   string
}

func (k PkgKey) String() string {
	return k.Ecosystem + "\x00" + k.Package
}

var (
	numRegex     = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})$`)
	wrenIdentRe  = regexp.MustCompile(`^[0-9A-Za-z-]+$`)
	cranePartRe  = regexp.MustCompile(`^[0-9A-Za-z.+~]+$`)
	heronSufRe   = regexp.MustCompile(`^(a|b|rc|\.post|\.dev)(0|[1-9][0-9]{0,8})$`)
)

func parseNumber(s string) (int, bool) {
	if !numRegex.MatchString(s) {
		return 0, false
	}
	v, err := strconv.Atoi(s)
	return v, err == nil
}

type ParsedVersion struct {
	Eco string
	Raw string

	// plain / wren
	Major int
	Minor int
	Patch int

	// wren prerelease
	HasPre   bool
	PreParts []wrenIdent

	// heron
	Epoch      int
	HeronRel   []int
	HeronKind  int // 0=.dev, 1=a, 2=b, 3=rc, 4=none, 5=.post
	HeronSufN  int

	// crane
	CraneUp  []craneRun
	CraneRev []craneRun
}

type wrenIdent struct {
	IsNum bool
	Num   int
	Str   string
}

type craneRun struct {
	NonDigit string
	HasDigit bool
	Digit    int
}

func parseVersionEco(eco, s string) (ParsedVersion, bool) {
	if len(s) == 0 || len(s) > 64 {
		return ParsedVersion{}, false
	}
	switch eco {
	case EcoPlain:
		m := verRegex.FindStringSubmatch(s)
		if m == nil {
			return ParsedVersion{}, false
		}
		maj, _ := strconv.Atoi(m[1])
		min, _ := strconv.Atoi(m[2])
		pat, _ := strconv.Atoi(m[3])
		return ParsedVersion{Eco: EcoPlain, Raw: s, Major: maj, Minor: min, Patch: pat}, true
	case EcoWren:
		return parseWren(s)
	case EcoHeron:
		return parseHeron(s)
	case EcoCrane:
		return parseCrane(s)
	default:
		return ParsedVersion{}, false
	}
}

func parseWren(s string) (ParsedVersion, bool) {
	pv := ParsedVersion{Eco: EcoWren, Raw: s}
	mainPart := s
	if idx := strings.IndexByte(mainPart, '+'); idx != -1 {
		build := mainPart[idx+1:]
		mainPart = mainPart[:idx]
		if build == "" {
			return ParsedVersion{}, false
		}
		for _, id := range strings.Split(build, ".") {
			if !wrenIdentRe.MatchString(id) {
				return ParsedVersion{}, false
			}
		}
	}
	if idx := strings.IndexByte(mainPart, '-'); idx != -1 {
		pre := mainPart[idx+1:]
		mainPart = mainPart[:idx]
		if pre == "" {
			return ParsedVersion{}, false
		}
		pv.HasPre = true
		parts := strings.Split(pre, ".")
		pv.PreParts = make([]wrenIdent, len(parts))
		for i, id := range parts {
			if !wrenIdentRe.MatchString(id) {
				return ParsedVersion{}, false
			}
			allDigits := true
			for j := 0; j < len(id); j++ {
				if id[j] < '0' || id[j] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				n, ok := parseNumber(id)
				if !ok {
					return ParsedVersion{}, false
				}
				pv.PreParts[i] = wrenIdent{IsNum: true, Num: n}
			} else {
				pv.PreParts[i] = wrenIdent{IsNum: false, Str: id}
			}
		}
	}
	m := verRegex.FindStringSubmatch(mainPart)
	if m == nil {
		return ParsedVersion{}, false
	}
	pv.Major, _ = strconv.Atoi(m[1])
	pv.Minor, _ = strconv.Atoi(m[2])
	pv.Patch, _ = strconv.Atoi(m[3])
	return pv, true
}

func parseHeron(s string) (ParsedVersion, bool) {
	pv := ParsedVersion{Eco: EcoHeron, Raw: s, HeronKind: 4}
	rest := s
	if idx := strings.IndexByte(rest, '!'); idx != -1 {
		epStr := rest[:idx]
		rest = rest[idx+1:]
		ep, ok := parseNumber(epStr)
		if !ok {
			return ParsedVersion{}, false
		}
		pv.Epoch = ep
	}
	if rest == "" {
		return ParsedVersion{}, false
	}
	// Find suffix if any: .postN, .devN, aN, bN, rcN
	sufIdx := -1
	for _, marker := range []string{".post", ".dev"} {
		if idx := strings.Index(rest, marker); idx != -1 {
			sufIdx = idx
			break
		}
	}
	if sufIdx == -1 {
		for i := 0; i < len(rest); i++ {
			if rest[i] == 'a' || rest[i] == 'b' || rest[i] == 'r' {
				sufIdx = i
				break
			}
		}
	}
	relStr := rest
	if sufIdx != -1 {
		relStr = rest[:sufIdx]
		sufStr := rest[sufIdx:]
		m := heronSufRe.FindStringSubmatch(sufStr)
		if m == nil {
			return ParsedVersion{}, false
		}
		n, _ := strconv.Atoi(m[2])
		pv.HeronSufN = n
		switch m[1] {
		case ".dev":
			pv.HeronKind = 0
		case "a":
			pv.HeronKind = 1
		case "b":
			pv.HeronKind = 2
		case "rc":
			pv.HeronKind = 3
		case ".post":
			pv.HeronKind = 5
		}
	}
	relParts := strings.Split(relStr, ".")
	if len(relParts) < 1 || len(relParts) > 5 {
		return ParsedVersion{}, false
	}
	pv.HeronRel = make([]int, len(relParts))
	for i, rp := range relParts {
		n, ok := parseNumber(rp)
		if !ok {
			return ParsedVersion{}, false
		}
		pv.HeronRel[i] = n
	}
	return pv, true
}

func splitCraneRuns(part string) ([]craneRun, bool) {
	if !cranePartRe.MatchString(part) {
		return nil, false
	}
	var runs []craneRun
	i := 0
	for i < len(part) {
		ndStart := i
		for i < len(part) && (part[i] < '0' || part[i] > '9') {
			i++
		}
		nd := part[ndStart:i]
		dStart := i
		for i < len(part) && part[i] >= '0' && part[i] <= '9' {
			i++
		}
		dStr := part[dStart:i]
		var r craneRun
		r.NonDigit = nd
		if len(dStr) > 0 {
			if len(dStr) > 9 {
				return nil, false
			}
			n, err := strconv.Atoi(dStr)
			if err != nil {
				return nil, false
			}
			r.HasDigit = true
			r.Digit = n
		}
		runs = append(runs, r)
	}
	return runs, true
}

func parseCrane(s string) (ParsedVersion, bool) {
	pv := ParsedVersion{Eco: EcoCrane, Raw: s}
	rest := s
	if idx := strings.IndexByte(rest, ':'); idx != -1 {
		epStr := rest[:idx]
		rest = rest[idx+1:]
		ep, ok := parseNumber(epStr)
		if !ok {
			return ParsedVersion{}, false
		}
		pv.Epoch = ep
	}
	if rest == "" || rest[0] < '0' || rest[0] > '9' {
		return ParsedVersion{}, false
	}
	upStr := rest
	revStr := "0"
	if idx := strings.IndexByte(rest, '-'); idx != -1 {
		upStr = rest[:idx]
		revStr = rest[idx+1:]
		if revStr == "" {
			return ParsedVersion{}, false
		}
	}
	upRuns, ok := splitCraneRuns(upStr)
	if !ok {
		return ParsedVersion{}, false
	}
	revRuns, ok := splitCraneRuns(revStr)
	if !ok {
		return ParsedVersion{}, false
	}
	pv.CraneUp = upRuns
	pv.CraneRev = revRuns
	return pv, true
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func cmpVersionEco(a, b ParsedVersion) int {
	if a.Eco != b.Eco {
		panic(fmt.Sprintf("comparing different ecosystems: %s vs %s", a.Eco, b.Eco))
	}
	switch a.Eco {
	case EcoPlain:
		if c := cmpInt(a.Major, b.Major); c != 0 {
			return c
		}
		if c := cmpInt(a.Minor, b.Minor); c != 0 {
			return c
		}
		return cmpInt(a.Patch, b.Patch)
	case EcoWren:
		if c := cmpInt(a.Major, b.Major); c != 0 {
			return c
		}
		if c := cmpInt(a.Minor, b.Minor); c != 0 {
			return c
		}
		if c := cmpInt(a.Patch, b.Patch); c != 0 {
			return c
		}
		if !a.HasPre && !b.HasPre {
			return 0
		}
		if !a.HasPre && b.HasPre {
			return 1
		}
		if a.HasPre && !b.HasPre {
			return -1
		}
		n := len(a.PreParts)
		if len(b.PreParts) < n {
			n = len(b.PreParts)
		}
		for i := 0; i < n; i++ {
			pa, pb := a.PreParts[i], b.PreParts[i]
			if pa.IsNum && pb.IsNum {
				if c := cmpInt(pa.Num, pb.Num); c != 0 {
					return c
				}
			} else if !pa.IsNum && !pb.IsNum {
				if pa.Str != pb.Str {
					if pa.Str < pb.Str {
						return -1
					}
					return 1
				}
			} else if pa.IsNum {
				return 1
			} else {
				return -1
			}
		}
		return cmpInt(len(a.PreParts), len(b.PreParts))
	case EcoHeron:
		if c := cmpInt(a.Epoch, b.Epoch); c != 0 {
			return c
		}
		n := len(a.HeronRel)
		if len(b.HeronRel) > n {
			n = len(b.HeronRel)
		}
		for i := 0; i < n; i++ {
			va, vb := 0, 0
			if i < len(a.HeronRel) {
				va = a.HeronRel[i]
			}
			if i < len(b.HeronRel) {
				vb = b.HeronRel[i]
			}
			if c := cmpInt(va, vb); c != 0 {
				return c
			}
		}
		if c := cmpInt(a.HeronKind, b.HeronKind); c != 0 {
			return c
		}
		if a.HeronKind == 4 {
			return 0
		}
		return cmpInt(a.HeronSufN, b.HeronSufN)
	case EcoCrane:
		if c := cmpInt(a.Epoch, b.Epoch); c != 0 {
			return c
		}
		if c := cmpCraneRuns(a.CraneUp, b.CraneUp); c != 0 {
			return c
		}
		return cmpCraneRuns(a.CraneRev, b.CraneRev)
	}
	return 0
}

func craneCharRank(ch byte) int {
	if ch == '~' {
		return 0
	}
	if ch == '.' {
		return 2
	}
	if ch == '+' {
		return 3
	}
	// letters
	return 1
}

func cmpCraneNonDigit(a, b string) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			ra, rb := craneCharRank(a[i]), craneCharRank(b[i])
			if ra != rb {
				return cmpInt(ra, rb)
			}
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	if len(a) == len(b) {
		return 0
	}
	if len(a) < len(b) {
		// end of run is older than any letter/./+, newer than ~
		if b[len(a)] == '~' {
			return 1
		}
		return -1
	}
	if a[len(b)] == '~' {
		return -1
	}
	return 1
}

func cmpCraneRuns(a, b []craneRun) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		var ra, rb craneRun
		if i < len(a) {
			ra = a[i]
		}
		if i < len(b) {
			rb = b[i]
		}
		if c := cmpCraneNonDigit(ra.NonDigit, rb.NonDigit); c != 0 {
			return c
		}
		if c := cmpInt(ra.Digit, rb.Digit); c != 0 {
			return c
		}
	}
	return 0
}
