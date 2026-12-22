package main

import (
	"sort"
	"strconv"
)

type Requirement struct {
	Package string `json:"package"`
	Range   Range  `json:"range"`
}

func validateRequires(eco, selfPkg string, in []Requirement) ([]Requirement, bool) {
	reqs := in
	if reqs == nil {
		reqs = []Requirement{}
	}
	if len(reqs) > 10 {
		return nil, false
	}
	seen := map[string]bool{}
	for _, rq := range reqs {
		if pkgRegex.MatchString(rq.Package) == false || rq.Package == selfPkg || seen[rq.Package] || validRangeEco(eco, rq.Range) == false {
			return nil, false
		}
		seen[rq.Package] = true
	}
	return reqs, true
}

func validRangeEco(eco string, rg Range) bool {
	var a, b ParsedVersion
	var ok bool
	if rg.Introduced != nil {
		a, ok = parseVersionEco(eco, *rg.Introduced)
		if ok == false {
			return false
		}
	}
	if rg.Fixed != nil {
		b, ok = parseVersionEco(eco, *rg.Fixed)
		if ok == false {
			return false
		}
	}
	return rg.Introduced == nil || rg.Fixed == nil || cmpVersionEco(a, b) < 0
}

// lookupReleaseEco returns the release for eco/package at a version
// equivalent to ver under the ecosystem's version rules, or nil.
func lookupReleaseEco(releases map[string]map[string]*Release, eco, pkg, ver string) *Release {
	m := releases[eco+"\x00"+pkg]
	if m == nil {
		return nil
	}
	pv, ok := parseVersionEco(eco, ver)
	if ok == false {
		return nil
	}
	for _, r := range m {
		rv, ok := parseVersionEco(eco, r.Version)
		if ok == false {
			continue
		}
		if cmpVersionEco(pv, rv) == 0 {
			return r
		}
	}
	return nil
}

// computeVia returns, for each running package key (eco+"\x00"+package),
// the names of the top-level packages that can reach it by following
// requirement edges among the running packages.
func computeVia(pkgs []DeploymentPackage, releases map[string]map[string]*Release) map[string][]string {
	running := map[string]bool{}
	names := map[string]string{}
	for _, p := range pkgs {
		k := p.Ecosystem + "\x00" + p.Package
		running[k] = true
		names[k] = p.Package
	}
	edges := map[string][]string{}
	indeg := map[string]int{}
	for _, p := range pkgs {
		k := p.Ecosystem + "\x00" + p.Package
		rel := lookupReleaseEco(releases, p.Ecosystem, p.Package, p.Version)
		if rel == nil {
			continue
		}
		for _, rq := range rel.Requires {
			rk := p.Ecosystem + "\x00" + rq.Package
			if running[rk] {
				edges[k] = append(edges[k], rk)
				indeg[rk]++
			}
		}
	}
	out := map[string][]string{}
	for k := range running {
		out[k] = []string{}
	}
	for k := range running {
		if indeg[k] == 0 {
			seen := map[string]bool{k: true}
			q := []string{k}
			for len(q) > 0 {
				cur := q[0]
				q = q[1:]
				out[cur] = appendUniqueName(out[cur], names[k])
				for _, nxt := range edges[cur] {
					if seen[nxt] == false {
						seen[nxt] = true
						q = append(q, nxt)
					}
				}
			}
		}
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}

func appendUniqueName(list []string, name string) []string {
	for _, x := range list {
		if x == name {
			return list
		}
	}
	return append(list, name)
}

// ---- as_of (stage 3: reading the past) ----
type ScanRecord struct {
	Day      int                 `json:"day"`
	Seq      int                 `json:"seq"`
	Packages []DeploymentPackage `json:"packages"`
}
type DepSnapshot struct {
	Day         int   `json:"day"`
	Criticality int   `json:"criticality"`
	Windows     []int `json:"windows"`
}

func recordScanHistory(st *State, depID string, day int, pkgs []DeploymentPackage) {
	if st.ScanHistory == nil {
		st.ScanHistory = make(map[string][]ScanRecord)
	}
	cp := make([]DeploymentPackage, len(pkgs))
	copy(cp, pkgs)
	st.ScanHistory[depID] = append(st.ScanHistory[depID], ScanRecord{Day: day, Packages: cp})
}
func recordDepSnapshot(st *State, depID string, day int, crit int, wins []int) {
	if st.DepHistory == nil {
		st.DepHistory = make(map[string][]DepSnapshot)
	}
	wc := make([]int, len(wins))
	copy(wc, wins)
	st.DepHistory[depID] = append(st.DepHistory[depID], DepSnapshot{Day: day, Criticality: crit, Windows: wc})
}
func packagesAt(st *State, dep *Deployment, day int) ([]DeploymentPackage, *int) {
	var pkgs []DeploymentPackage
	bestDay := -1
	for _, r := range st.ScanHistory[dep.DeploymentID] {
		if r.Day <= day && r.Day >= bestDay {
			pkgs = r.Packages
			bestDay = r.Day
		}
	}
	if bestDay >= 0 {
		return pkgs, &bestDay
	}
	if dep.LastScanDay != nil && *dep.LastScanDay <= day {
		return dep.Packages, dep.LastScanDay
	}
	return nil, nil
}
func critWindowsAt(st *State, dep *Deployment, day int) (int, []int) {
	crit := dep.Criticality
	wins := dep.Windows
	for _, r := range st.DepHistory[dep.DeploymentID] {
		if r.Day <= day {
			crit = r.Criticality
			wins = r.Windows
		}
	}
	return crit, wins
}
func releasesAsOf(rels map[string]map[string]*Release, day int) map[string]map[string]*Release {
	out := make(map[string]map[string]*Release)
	for k, m := range rels {
		for ver, rel := range m {
			if rel.Day <= day {
				if out[k] == nil {
					out[k] = make(map[string]*Release)
				}
				out[k][ver] = rel
			}
		}
	}
	return out
}
func isExposedAt(st *State, dep *Deployment, adv *Advisory, day int) bool {
	if adv.PublishedDay > day {
		return false
	}
	pkgs, _ := packagesAt(st, dep, day)
	if pkgs == nil {
		return false
	}
	for _, p := range pkgs {
		if p.Ecosystem == adv.Ecosystem && p.Package == adv.Package {
			pv, ok := parseVersionEco(adv.Ecosystem, p.Version)
			if ok == false {
				return false
			}
			return advExposed(adv, pv)
		}
	}
	return false
}
func openedDayAt(st *State, dep *Deployment, adv *Advisory, day int) int {
	d := day
	for d > 0 && isExposedAt(st, dep, adv, d-1) {
		d--
	}
	return d
}
func exposuresAsOf(st *State, day int) []*Exposure {
	rels := releasesAsOf(st.Releases, day)
	var out []*Exposure
	for _, dep := range st.Deployments {
		pkgs, _ := packagesAt(st, dep, day)
		if pkgs == nil {
			continue
		}
		viaMap := computeVia(pkgs, rels)
		for _, adv := range st.Advisories {
			if adv.PublishedDay > day {
				continue
			}
			var ver string
			found := false
			for _, p := range pkgs {
				if p.Ecosystem == adv.Ecosystem && p.Package == adv.Package {
					ver = p.Version
					found = true
					break
				}
			}
			if found == false {
				continue
			}
			pv, ok := parseVersionEco(adv.Ecosystem, ver)
			if ok == false || advExposed(adv, pv) == false {
				continue
			}
			opened := openedDayAt(st, dep, adv, day)
			via := viaMap[adv.Ecosystem+"\x00"+adv.Package]
			if via == nil {
				via = []string{}
			}
			out = append(out, &Exposure{DeploymentID: dep.DeploymentID, AdvisoryID: adv.AdvisoryID, Ecosystem: adv.Ecosystem, Package: adv.Package, Version: ver, OpenedDay: opened, FixBy: opened + fixByOffset(adv.Severity), Via: via})
		}
	}
	return out
}
func parseAsOfValue(s string, floor, highest int) (int, bool, bool) {
	if s == "" {
		return 0, false, true
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < floor || v > highest {
		return 0, true, false
	}
	return v, true, true
}
func deploymentAsOf(st *State, dep *Deployment, day int) *Deployment {
	pkgs, lastScan := packagesAt(st, dep, day)
	if lastScan == nil {
		return nil
	}
	crit, wins := critWindowsAt(st, dep, day)
	cp := *dep
	cp.Criticality = crit
	cp.Windows = wins
	if pkgs != nil {
		cp.Packages = pkgs
	} else {
		cp.Packages = nil
	}
	cp.LastScanDay = lastScan
	return &cp
}
func exposureWeightAt(exp *Exposure, adv *Advisory, crit int, day int) int {
	if adv == nil {
		return 0
	}
	w := crit * adv.Severity
	if adv.ExploitedDay != nil && *adv.ExploitedDay <= day {
		w *= 10
	}
	if day > exp.FixBy {
		w *= 5
	}
	return w
}

// seedImportHistory rebuilds the as_of history for an imported document
// that carries none (for example a stage-2 export).
func seedImportHistory(st *State) {
	if st.ScanHistory == nil {
		st.ScanHistory = make(map[string][]ScanRecord)
	}
	if st.DepHistory == nil {
		st.DepHistory = make(map[string][]DepSnapshot)
	}
	if len(st.ScanHistory) > 0 || len(st.DepHistory) > 0 {
		return
	}
	if st.AsOfFloor < st.HighestDay {
		st.AsOfFloor = st.HighestDay
	}
	for depID, dep := range st.Deployments {
		if dep == nil || dep.LastScanDay == nil {
			continue
		}
		last := *dep.LastScanDay
		m := st.OpenExposures[depID]
		anchor := last
		for _, exp := range m {
			if exp != nil && exp.OpenedDay < anchor {
				anchor = exp.OpenedDay
			}
		}
		if anchor < last {
			recordScanHistory(st, depID, anchor, dep.Packages)
		}
		recordScanHistory(st, depID, last, dep.Packages)
		recordDepSnapshot(st, depID, last, dep.Criticality, dep.Windows)
		viaMap := computeVia(dep.Packages, st.Releases)
		for _, exp := range m {
			if exp == nil {
				continue
			}
			if via, ok := viaMap[exp.Ecosystem+"\x00"+exp.Package]; ok {
				exp.Via = via
			} else {
				exp.Via = []string{exp.Package}
			}
		}
	}
}

// ---- stage-3 plan policy (rule 3, rule 4 sets) ----
type planKey struct{ dep, eco, pkg string }
type planBuilder struct {
	s      *Server
	day    int
	slots  int
	chosen map[planKey]string
	groups map[string]bool
	order  []Upgrade
}

func planGroup(dep, eco, pkg, ver string) string {
	gk := eco + "|" + pkg + "|" + ver
	if eco == "plain" {
		gk = dep + "|" + gk
	}
	return gk
}
func (b *planBuilder) costAfter(extra map[planKey]string) int {
	n := len(b.groups)
	for k, v := range extra {
		if !b.groups[planGroup(k.dep, k.eco, k.pkg, v)] {
			n++
		}
	}
	return n
}
func (b *planBuilder) add(extra map[planKey]string) {
	for k, v := range extra {
		b.chosen[k] = v
		b.groups[planGroup(k.dep, k.eco, k.pkg, v)] = true
		b.order = append(b.order, Upgrade{DeploymentID: k.dep, Ecosystem: k.eco, Package: k.pkg, Version: v})
	}
}

type brokenReq struct {
	hEco, hPkg string
	dEco, dPkg string
	rng        Range
}

func (b *planBuilder) firstBroken(dep *Deployment, ups map[planKey]string) *brokenReq {
	running := make(map[string]string)
	for _, dp := range dep.Packages {
		running[dp.Ecosystem+"\x00"+dp.Package] = dp.Version
	}
	moved := make(map[string]bool)
	for k, v := range ups {
		if k.dep != dep.DeploymentID {
			continue
		}
		key := k.eco + "\x00" + k.pkg
		running[key] = v
		moved[key] = true
	}
	for _, dp := range dep.Packages {
		hk := dp.Ecosystem + "\x00" + dp.Package
		v := running[hk]
		rel := lookupReleaseEco(b.s.state.Releases, dp.Ecosystem, dp.Package, v)
		if rel == nil {
			continue
		}
		for _, req := range rel.Requires {
			dk := dp.Ecosystem + "\x00" + req.Package
			if !moved[hk] && !moved[dk] {
				continue
			}
			dv, ok := running[dk]
			if !ok {
				return &brokenReq{hEco: dp.Ecosystem, hPkg: dp.Package, dEco: dp.Ecosystem, dPkg: req.Package, rng: req.Range}
			}
			pv, ok := parseVersionEco(dp.Ecosystem, dv)
			if !ok || !req.Range.containsEco(dp.Ecosystem, pv) {
				return &brokenReq{hEco: dp.Ecosystem, hPkg: dp.Package, dEco: dp.Ecosystem, dPkg: req.Package, rng: req.Range}
			}
		}
	}
	return nil
}
func (b *planBuilder) versions(eco, pkg, cur string, adv *Advisory, rng *Range) []string {
	curP, ok := parseVersionEco(eco, cur)
	if !ok {
		return nil
	}
	m := b.s.state.Releases[eco+"\x00"+pkg]
	var out []string
	for vs, rel := range m {
		if rel.Yanked {
			continue
		}
		pv, ok := parseVersionEco(eco, vs)
		if !ok || cmpVersionEco(pv, curP) <= 0 {
			continue
		}
		if adv != nil && advExposed(adv, pv) {
			continue
		}
		if rng != nil && !rng.containsEco(eco, pv) {
			continue
		}
		out = append(out, vs)
	}
	sort.Slice(out, func(i, j int) bool {
		pi, _ := parseVersionEco(eco, out[i])
		pj, _ := parseVersionEco(eco, out[j])
		return cmpVersionEco(pi, pj) < 0
	})
	return out
}
func (b *planBuilder) runVer(dep *Deployment, eco, pkg string) (string, bool) {
	for _, dp := range dep.Packages {
		if dp.Ecosystem == eco && dp.Package == pkg {
			return dp.Version, true
		}
	}
	return "", false
}
func (b *planBuilder) allows(dep *Deployment, extra map[planKey]string) bool {
	if b.costAfter(extra) > b.slots {
		return false
	}
	merged := make(map[planKey]string)
	for k, v := range b.chosen {
		merged[k] = v
	}
	for k, v := range extra {
		merged[k] = v
	}
	return b.firstBroken(dep, merged) == nil
}
func (b *planBuilder) searchSet(dep *Deployment, chosen map[planKey]string, best *map[planKey]string, bestSize *int, nodes *int) {
	*nodes++
	if *nodes > 20000 {
		return
	}
	if len(chosen) >= *bestSize {
		return
	}
	merged := make(map[planKey]string)
	for k, v := range b.chosen {
		merged[k] = v
	}
	for k, v := range chosen {
		merged[k] = v
	}
	if b.costAfter(chosen) > b.slots {
		return
	}
	br := b.firstBroken(dep, merged)
	if br == nil {
		if len(chosen) < *bestSize {
			*bestSize = len(chosen)
			nb := make(map[planKey]string, len(chosen))
			for k, v := range chosen {
				nb[k] = v
			}
			*best = nb
		}
		return
	}
	if *bestSize == 1 {
		return
	}
	dk := planKey{dep: dep.DeploymentID, eco: br.dEco, pkg: br.dPkg}
	if _, ok := b.chosen[dk]; !ok {
		if _, ok := chosen[dk]; !ok {
			if cur, ok := b.runVer(dep, br.dEco, br.dPkg); ok {
				for _, v := range b.versions(br.dEco, br.dPkg, cur, nil, &br.rng) {
					chosen[dk] = v
					b.searchSet(dep, chosen, best, bestSize, nodes)
					delete(chosen, dk)
					if *bestSize == 1 {
						return
					}
				}
			}
		}
	}
	hk := planKey{dep: dep.DeploymentID, eco: br.hEco, pkg: br.hPkg}
	if _, ok := b.chosen[hk]; !ok {
		if _, ok := chosen[hk]; !ok {
			if cur, ok := b.runVer(dep, br.hEco, br.hPkg); ok {
				for _, v := range b.versions(br.hEco, br.hPkg, cur, nil, nil) {
					chosen[hk] = v
					b.searchSet(dep, chosen, best, bestSize, nodes)
					delete(chosen, hk)
					if *bestSize == 1 {
						return
					}
				}
			}
		}
	}
}
func (b *planBuilder) findSet(dep *Deployment, eco, pkg string, closers []string) map[planKey]string {
	var best map[planKey]string
	bestSize := 1 << 30
	nodes := 0
	for _, cv := range closers {
		if nodes > 20000 {
			break
		}
		chosen := map[planKey]string{{dep: dep.DeploymentID, eco: eco, pkg: pkg}: cv}
		b.searchSet(dep, chosen, &best, &bestSize, &nodes)
		if bestSize == 1 {
			break
		}
	}
	return best
}

type planItem struct {
	exp     *Exposure
	weight  int
	closers []string
}

func (s *Server) buildPlan(day, slots int) []Upgrade {
	b := &planBuilder{s: s, day: day, slots: slots}
	b.chosen = make(map[planKey]string)
	b.groups = make(map[string]bool)
	b.order = []Upgrade{}
	var items []planItem
	for _, byAdv := range s.state.OpenExposures {
		for _, exp := range byAdv {
			dep := s.state.Deployments[exp.DeploymentID]
			if dep == nil {
				continue
			}
			wd := day % 7
			win := false
			for _, w := range dep.Windows {
				if w == wd {
					win = true
					break
				}
			}
			if !win {
				continue
			}
			adv := s.state.Advisories[exp.AdvisoryID]
			if adv == nil {
				continue
			}
			cur, ok := b.runVer(dep, exp.Ecosystem, exp.Package)
			if !ok {
				continue
			}
			closers := b.versions(exp.Ecosystem, exp.Package, cur, adv, nil)
			if len(closers) == 0 {
				continue
			}
			items = append(items, planItem{exp: exp, weight: s.exposureWeight(exp, day), closers: closers})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].weight != items[j].weight {
			return items[i].weight > items[j].weight
		}
		if items[i].exp.DeploymentID != items[j].exp.DeploymentID {
			return items[i].exp.DeploymentID < items[j].exp.DeploymentID
		}
		return items[i].exp.AdvisoryID < items[j].exp.AdvisoryID
	})
	for {
		added := false
		for _, it := range items {
			dep := s.state.Deployments[it.exp.DeploymentID]
			if dep == nil {
				continue
			}
			key := planKey{dep: it.exp.DeploymentID, eco: it.exp.Ecosystem, pkg: it.exp.Package}
			if _, done := b.chosen[key]; done {
				continue
			}
			for _, cv := range it.closers {
				extra := map[planKey]string{key: cv}
				if b.allows(dep, extra) {
					b.add(extra)
					added = true
					break
				}
			}
		}
		if added {
			continue
		}
		var set map[planKey]string
		for _, it := range items {
			dep := s.state.Deployments[it.exp.DeploymentID]
			if dep == nil {
				continue
			}
			key := planKey{dep: it.exp.DeploymentID, eco: it.exp.Ecosystem, pkg: it.exp.Package}
			if _, done := b.chosen[key]; done {
				continue
			}
			if st := b.findSet(dep, it.exp.Ecosystem, it.exp.Package, it.closers); st != nil {
				set = st
				break
			}
		}
		if set == nil {
			break
		}
		b.add(set)
	}
	return b.order
}
