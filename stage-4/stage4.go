package main

import (
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
)

type RequestSeq struct {
	Day int `json:"day"`
	Seq int `json:"seq"`
}

type AdvEvent struct {
	Kind         string  `json:"kind"` // "publish", "amend", "withdraw", "exploited"
	Day          int     `json:"day"`
	Seq          int     `json:"seq"`
	Ranges       []Range `json:"ranges,omitempty"`
	Severity     *int    `json:"severity,omitempty"`
	ExploitedDay *int    `json:"exploited_day,omitempty"`
}

type Acceptance struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	From         int    `json:"from"`
	Until        int    `json:"until"`
	Seq          int    `json:"seq"`
}

func (s *Server) allocSeq(day int) int {
	s.state.NextSeq++
	seq := s.state.NextSeq
	s.state.RequestLog = append(s.state.RequestLog, RequestSeq{Day: day, Seq: seq})
	return seq
}

func maxSeqForKnown(st *State, known int) int {
	minSeq := math.MaxInt
	for _, r := range st.RequestLog {
		if r.Day > known && r.Seq < minSeq {
			minSeq = r.Seq
		}
	}
	if minSeq == math.MaxInt {
		return math.MaxInt
	}
	return minSeq - 1
}

func parseKnownValue(s string, asOfPresent bool, asOf, floor, highest int) (int, bool, bool) {
	if s == "" {
		return 0, false, true
	}
	if !asOfPresent {
		return 0, true, false
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < asOf || v < floor || v > highest {
		return 0, true, false
	}
	return v, true, true
}

func advStateAt(st *State, advID string, day, maxSeq int) (published bool, withdrawn bool, ranges []Range, severity int, exploitedDay *int) {
	adv := st.Advisories[advID]
	if adv == nil {
		return false, false, nil, 0, nil
	}
	events := st.AdvHistory[advID]
	if len(events) == 0 {
		if adv.PublishedDay > day {
			return false, false, nil, 0, nil
		}
		var expDay *int
		if adv.ExploitedDay != nil && *adv.ExploitedDay <= day {
			v := *adv.ExploitedDay
			expDay = &v
		}
		return true, false, adv.Ranges, adv.Severity, expDay
	}

	type evItem struct {
		ev AdvEvent
	}
	var relevant []AdvEvent
	for _, ev := range events {
		if ev.Seq <= maxSeq && ev.Day <= day {
			relevant = append(relevant, ev)
		}
	}
	sort.Slice(relevant, func(i, j int) bool {
		if relevant[i].Day != relevant[j].Day {
			return relevant[i].Day < relevant[j].Day
		}
		return relevant[i].Seq < relevant[j].Seq
	})
	for _, ev := range relevant {
		switch ev.Kind {
		case "publish":
			published = true
			ranges = ev.Ranges
			if ev.Severity != nil {
				severity = *ev.Severity
			}
		case "amend":
			if ev.Ranges != nil {
				ranges = ev.Ranges
			}
			if ev.Severity != nil {
				severity = *ev.Severity
			}
		case "withdraw":
			withdrawn = true
		case "exploited":
			if ev.ExploitedDay != nil && *ev.ExploitedDay <= day {
				v := *ev.ExploitedDay
				exploitedDay = &v
			}
		}
	}
	return published, withdrawn, ranges, severity, exploitedDay
}

func packagesAtSeq(st *State, dep *Deployment, day, maxSeq int) ([]DeploymentPackage, *int) {
	recs := st.ScanHistory[dep.DeploymentID]
	if len(recs) == 0 {
		if dep.LastScanDay == nil || *dep.LastScanDay > day {
			return nil, nil
		}
		return dep.Packages, dep.LastScanDay
	}
	bestIdx := -1
	for i, r := range recs {
		if r.Seq <= maxSeq && r.Day <= day {
			if bestIdx == -1 || r.Day > recs[bestIdx].Day || (r.Day == recs[bestIdx].Day && r.Seq > recs[bestIdx].Seq) {
				bestIdx = i
			}
		}
	}
	if bestIdx == -1 {
		return nil, nil
	}
	d := recs[bestIdx].Day
	return recs[bestIdx].Packages, &d
}

func isExposedAtMoment(st *State, dep *Deployment, adv *Advisory, day, seq int) (bool, *DeploymentPackage, []string) {
	pub, wd, ranges, _, _ := advStateAt(st, adv.AdvisoryID, day, seq)
	if !pub || wd {
		return false, nil, nil
	}
	pkgs, _ := packagesAtSeq(st, dep, day, seq)
	if len(pkgs) == 0 {
		return false, nil, nil
	}
	for i := range pkgs {
		p := &pkgs[i]
		if p.Ecosystem == adv.Ecosystem && p.Package == adv.Package {
			pv, ok := parseVersionEco(p.Ecosystem, p.Version)
			if !ok {
				continue
			}
			for _, rg := range ranges {
				if rg.containsEco(p.Ecosystem, pv) {
					rels := releasesAsOf(st.Releases, day)
					viaMap := computeVia(pkgs, rels)
					via := viaMap[p.Ecosystem+"\x00"+p.Package]
					if via == nil {
						via = []string{}
					}
					return true, p, via
				}
			}
		}
	}
	return false, nil, nil
}

func exposuresAt(st *State, day, maxSeq int) []*Exposure {
	var out []*Exposure
	for _, dep := range st.Deployments {
		for _, adv := range st.Advisories {
			// Collect all relevant moments for (dep, adv) up to (day, maxSeq)
			type moment struct {
				day int
				seq int
			}
			var moments []moment
			for _, r := range st.ScanHistory[dep.DeploymentID] {
				if r.Seq <= maxSeq && r.Day <= day {
					moments = append(moments, moment{day: r.Day, seq: r.Seq})
				}
			}
			for _, ev := range st.AdvHistory[adv.AdvisoryID] {
				if ev.Seq <= maxSeq && ev.Day <= day {
					moments = append(moments, moment{day: ev.Day, seq: ev.Seq})
				}
			}
			if len(moments) == 0 {
				// Fallback for imported state without history
				if isExposedAt(st, dep, adv, day) {
					pkgs, _ := packagesAtSeq(st, dep, day, maxSeq)
					for i := range pkgs {
						p := &pkgs[i]
						if p.Ecosystem == adv.Ecosystem && p.Package == adv.Package {
							pv, ok := parseVersionEco(p.Ecosystem, p.Version)
							if ok {
								exposed := false
								for _, rg := range adv.Ranges {
									if rg.containsEco(p.Ecosystem, pv) {
										exposed = true
										break
									}
								}
								if exposed {
									rels := releasesAsOf(st.Releases, day)
									viaMap := computeVia(pkgs, rels)
									via := viaMap[p.Ecosystem+"\x00"+p.Package]
									if via == nil {
										via = []string{}
									}
									od := openedDayAt(st, dep, adv, day)
									out = append(out, &Exposure{
										DeploymentID: dep.DeploymentID,
										AdvisoryID:   adv.AdvisoryID,
										Ecosystem:    adv.Ecosystem,
										Package:      adv.Package,
										Version:      p.Version,
										OpenedDay:    od,
										FixBy:        od + fixByOffset(adv.Severity),
										Via:          via,
									})
									break
								}
							}
						}
					}
				}
				continue
			}

			sort.Slice(moments, func(i, j int) bool {
				if moments[i].day != moments[j].day {
					return moments[i].day < moments[j].day
				}
				return moments[i].seq < moments[j].seq
			})

			currentlyExposed := false
			openedDay := 0
			var lastPkg *DeploymentPackage
			var lastVia []string
			for _, m := range moments {
				exp, pkg, via := isExposedAtMoment(st, dep, adv, m.day, m.seq)
				if exp {
					if !currentlyExposed {
						currentlyExposed = true
						openedDay = m.day
					}
					lastPkg = pkg
					lastVia = via
				} else {
					currentlyExposed = false
					lastPkg = nil
					lastVia = nil
				}
			}

			if currentlyExposed && lastPkg != nil {
				_, _, _, sevOnDay, _ := advStateAt(st, adv.AdvisoryID, day, maxSeq)
				out = append(out, &Exposure{
					DeploymentID: dep.DeploymentID,
					AdvisoryID:   adv.AdvisoryID,
					Ecosystem:    adv.Ecosystem,
					Package:      adv.Package,
					Version:      lastPkg.Version,
					OpenedDay:    openedDay,
					FixBy:        openedDay + fixByOffset(sevOnDay),
					Via:          lastVia,
				})
			}
		}
	}
	return out
}

func acceptedUntilAt(st *State, depID, advID string, day, maxSeq int) *int {
	var best *int
	for _, acc := range st.Acceptances {
		if acc.Seq <= maxSeq && acc.DeploymentID == depID && acc.AdvisoryID == advID && acc.From <= day && day <= acc.Until {
			if best == nil || acc.Until > *best {
				v := acc.Until
				best = &v
			}
		}
	}
	return best
}

func (s *Server) recomputeOpenExposures() {
	s.state.OpenExposures = make(map[string]map[string]*Exposure)
	for _, exp := range exposuresAt(s.state, s.state.HighestDay, math.MaxInt) {
		if s.state.OpenExposures[exp.DeploymentID] == nil {
			s.state.OpenExposures[exp.DeploymentID] = make(map[string]*Exposure)
		}
		s.state.OpenExposures[exp.DeploymentID][exp.AdvisoryID] = exp
	}
}

func (s *Server) handleAmendAdvisory(w http.ResponseWriter, r *http.Request, caller Caller, advID string) {
	if caller.Kind != "feed" {
		writeError(w, http.StatusForbidden, "forbidden", "feed role required")
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "cannot read body")
		return
	}
	key, rec, keyOK := s.checkIdempotency(caller, r, body)
	if !keyOK {
		writeError(w, http.StatusConflict, "idempotency_conflict", "idempotency key reused with different request")
		return
	}
	if rec != nil {
		writeRawJSON(w, rec.Status, rec.RespBody)
		return
	}

	var req struct {
		Day      *int    `json:"day"`
		Ranges   []Range `json:"ranges"`
		Severity *int    `json:"severity"`
	}
	if err := decodeStrict(body, &req); err != nil || req.Day == nil || *req.Day < 0 || (req.Ranges == nil && req.Severity == nil) {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusUnprocessableEntity, "validation_failed", "invalid amendment")
		return
	}
	if req.Severity != nil && (*req.Severity < 0 || *req.Severity > 100) {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusUnprocessableEntity, "validation_failed", "invalid severity")
		return
	}

	adv := s.state.Advisories[advID]
	if adv == nil {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusNotFound, "not_found", "unknown advisory")
		return
	}
	if req.Ranges != nil {
		if len(req.Ranges) == 0 {
			s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusUnprocessableEntity, "validation_failed", "ranges must be non-empty")
			return
		}
		for _, rg := range req.Ranges {
			if !validRangeEco(adv.Ecosystem, rg) {
				s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusUnprocessableEntity, "validation_failed", "invalid range")
				return
			}
		}
	}
	if *req.Day < s.state.HighestDay {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "stale_time", "day is in the past")
		return
	}
	if adv.WithdrawnDay != nil {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "withdrawn", "advisory is withdrawn")
		return
	}

	s.state.HighestDay = *req.Day
	seq := s.allocSeq(*req.Day)
	if req.Ranges != nil {
		adv.Ranges = req.Ranges
	}
	if req.Severity != nil {
		adv.Severity = *req.Severity
	}
	d := *req.Day
	adv.AmendedDay = &d
	s.state.AdvHistory[advID] = append(s.state.AdvHistory[advID], AdvEvent{
		Kind:     "amend",
		Day:      *req.Day,
		Seq:      seq,
		Ranges:   req.Ranges,
		Severity: req.Severity,
	})
	s.recomputeOpenExposures()
	_ = s.persist()
	s.respondAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusOK, map[string]any{"advisory": adv})
}

func (s *Server) handleWithdrawAdvisory(w http.ResponseWriter, r *http.Request, caller Caller, advID string) {
	if caller.Kind != "feed" {
		writeError(w, http.StatusForbidden, "forbidden", "feed role required")
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "cannot read body")
		return
	}
	key, rec, keyOK := s.checkIdempotency(caller, r, body)
	if !keyOK {
		writeError(w, http.StatusConflict, "idempotency_conflict", "idempotency key reused with different request")
		return
	}
	if rec != nil {
		writeRawJSON(w, rec.Status, rec.RespBody)
		return
	}

	var req struct {
		Day *int `json:"day"`
	}
	if err := decodeStrict(body, &req); err != nil || req.Day == nil || *req.Day < 0 {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusUnprocessableEntity, "validation_failed", "invalid withdrawal")
		return
	}

	adv := s.state.Advisories[advID]
	if adv == nil {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusNotFound, "not_found", "unknown advisory")
		return
	}
	if *req.Day < s.state.HighestDay {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "stale_time", "day is in the past")
		return
	}
	if adv.WithdrawnDay != nil {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "withdrawn", "advisory is withdrawn")
		return
	}

	s.state.HighestDay = *req.Day
	seq := s.allocSeq(*req.Day)
	d := *req.Day
	adv.WithdrawnDay = &d
	s.state.AdvHistory[advID] = append(s.state.AdvHistory[advID], AdvEvent{
		Kind: "withdraw",
		Day:  *req.Day,
		Seq:  seq,
	})
	s.recomputeOpenExposures()
	_ = s.persist()
	s.respondAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusOK, map[string]any{"advisory": adv})
}

func (s *Server) handleCreateAcceptance(w http.ResponseWriter, r *http.Request, caller Caller) {
	if caller.Kind != "team" && caller.Kind != "ops" {
		writeError(w, http.StatusForbidden, "forbidden", "team or ops role required")
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "cannot read body")
		return
	}
	key, rec, keyOK := s.checkIdempotency(caller, r, body)
	if !keyOK {
		writeError(w, http.StatusConflict, "idempotency_conflict", "idempotency key reused with different request")
		return
	}
	if rec != nil {
		writeRawJSON(w, rec.Status, rec.RespBody)
		return
	}

	var req struct {
		DeploymentID string `json:"deployment_id"`
		AdvisoryID   string `json:"advisory_id"`
		Until        *int   `json:"until"`
		Day          *int   `json:"day"`
	}
	if err := decodeStrict(body, &req); err != nil || req.DeploymentID == "" || req.AdvisoryID == "" || req.Day == nil || req.Until == nil || *req.Day < 0 || *req.Until < *req.Day {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusUnprocessableEntity, "validation_failed", "invalid acceptance")
		return
	}
	if *req.Day < s.state.HighestDay {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "stale_time", "day is in the past")
		return
	}
	dep := s.state.Deployments[req.DeploymentID]
	if dep == nil || (caller.Kind == "team" && dep.TeamID != caller.TeamID) {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusNotFound, "not_found", "unknown deployment")
		return
	}
	if s.state.OpenExposures[req.DeploymentID] == nil || s.state.OpenExposures[req.DeploymentID][req.AdvisoryID] == nil {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "not_exposed", "deployment is not exposed to advisory")
		return
	}

	s.state.HighestDay = *req.Day
	seq := s.allocSeq(*req.Day)
	acc := Acceptance{
		DeploymentID: req.DeploymentID,
		AdvisoryID:   req.AdvisoryID,
		From:         *req.Day,
		Until:        *req.Until,
		Seq:          seq,
	}
	s.state.Acceptances = append(s.state.Acceptances, acc)
	_ = s.persist()
	s.respondAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusCreated, map[string]any{
		"acceptance": map[string]any{
			"deployment_id": acc.DeploymentID,
			"advisory_id":   acc.AdvisoryID,
			"from":          acc.From,
			"until":         acc.Until,
		},
	})
}

func readBody(r *http.Request) ([]byte, error) {
	return io.ReadAll(r.Body)
}
