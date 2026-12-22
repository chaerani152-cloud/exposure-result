package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

var (
	pkgRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	idRegex  = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	verRegex = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
)

type Version struct {
	Major int
	Minor int
	Patch int
	Raw   string
}

func parseVersion(s string) (Version, bool) {
	m := verRegex.FindStringSubmatch(s)
	if m == nil {
		return Version{}, false
	}
	maj, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	pat, _ := strconv.Atoi(m[3])
	return Version{Major: maj, Minor: min, Patch: pat, Raw: s}, true
}

func cmpVersion(a, b Version) int {
	if a.Major != b.Major {
		if a.Major < b.Major {
			return -1
		}
		return 1
	}
	if a.Minor != b.Minor {
		if a.Minor < b.Minor {
			return -1
		}
		return 1
	}
	if a.Patch != b.Patch {
		if a.Patch < b.Patch {
			return -1
		}
		return 1
	}
	return 0
}

type Range struct {
	Introduced *string `json:"introduced"`
	Fixed      *string `json:"fixed"`
}

func (r Range) containsEco(eco string, v ParsedVersion) bool {
	if r.Introduced != nil {
		iv, _ := parseVersionEco(eco, *r.Introduced)
		if cmpVersionEco(v, iv) < 0 {
			return false
		}
	}
	if r.Fixed != nil {
		fv, _ := parseVersionEco(eco, *r.Fixed)
		if cmpVersionEco(v, fv) >= 0 {
			return false
		}
	}
	return true
}

func (r Range) contains(v Version) bool {
	if r.Introduced != nil {
		iv, _ := parseVersion(*r.Introduced)
		if cmpVersion(v, iv) < 0 {
			return false
		}
	}
	if r.Fixed != nil {
		fv, _ := parseVersion(*r.Fixed)
		if cmpVersion(v, fv) >= 0 {
			return false
		}
	}
	return true
}

type Team struct {
	TeamID string `json:"team_id"`
	Token  string `json:"token"`
}

type DeploymentPackage struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
}

type Freeze struct {
	DeploymentID string `json:"deployment_id"`
	From         int    `json:"from"`
	Until        int    `json:"until"`
	Day          int    `json:"day"`
}

type Deployment struct {
	DeploymentID string              `json:"deployment_id"`
	TeamID       string              `json:"team_id"`
	Criticality  int                 `json:"criticality"`
	Windows      []int               `json:"windows"`
	Packages     []DeploymentPackage `json:"packages"`
	LastScanDay  *int                `json:"last_scan_day"`
	Freezes      []Freeze            `json:"freezes,omitempty"`
}

type Release struct {
	Ecosystem string        `json:"ecosystem"`
	Package   string        `json:"package"`
	Version   string        `json:"version"`
	Day       int           `json:"day"`
	Yanked    bool          `json:"yanked,omitempty"`
	Requires  []Requirement `json:"requires"`
}

type Yank struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Day       int    `json:"day"`
}

type Advisory struct {
	AdvisoryID   string  `json:"advisory_id"`
	Ecosystem    string  `json:"ecosystem"`
	Package      string  `json:"package"`
	Ranges       []Range `json:"ranges"`
	Severity     int     `json:"severity"`
	Likelihood   int     `json:"likelihood"`
	PublishedDay int     `json:"published_day"`
	ExploitedDay *int    `json:"exploited_day"`
	AmendedDay   *int    `json:"amended_day"`
	WithdrawnDay *int    `json:"withdrawn_day"`
}

type Exposure struct {
	DeploymentID string   `json:"deployment_id"`
	AdvisoryID   string   `json:"advisory_id"`
	Ecosystem    string   `json:"ecosystem"`
	Package      string   `json:"package"`
	Version      string   `json:"version"`
	OpenedDay    int      `json:"opened_day"`
	FixBy        int      `json:"fix_by"`
	Via          []string `json:"via"`
}

type Upgrade struct {
	DeploymentID string `json:"deployment_id"`
	Ecosystem    string `json:"ecosystem"`
	Package      string `json:"package"`
	Version      string `json:"version"`
}

type Plan struct {
	Day      int       `json:"day"`
	Slots    int       `json:"slots"`
	Upgrades []Upgrade `json:"upgrades"`
}

type IdempotencyRecord struct {
	Method   string `json:"method"`
	Path     string `json:"path"`
	BodyHash string `json:"body_hash"`
	Status   int    `json:"status"`
	RespBody string `json:"resp_body"`
}

type Caller struct {
	Kind   string // "feed", "scanner", "ops", "team"
	TeamID string // only for "team"
}

func (c Caller) Key() string {
	if c.Kind == "team" {
		return "team:" + c.TeamID
	}
	return c.Kind
}

type State struct {
	FormatVersion int                                     `json:"format_version"`
	HighestDay    int                                     `json:"highest_day"`
	AsOfFloor     int                                     `json:"as_of_floor"`
	FeedToken     string                                  `json:"feed_token"`
	ScannerToken  string                                  `json:"scanner_token"`
	OpsToken      string                                  `json:"ops_token"`
	UsedTokens    map[string]bool                         `json:"used_tokens"`
	Teams         map[string]*Team                        `json:"teams"`
	Deployments   map[string]*Deployment                  `json:"deployments"`
	Releases      map[string]map[string]*Release          `json:"releases"` // package -> version -> Release
	Advisories    map[string]*Advisory                    `json:"advisories"`
	OpenExposures map[string]map[string]*Exposure         `json:"open_exposures"` // deployment_id -> advisory_id -> Exposure
	Plans         map[int]*Plan                           `json:"plans"`          // day -> Plan
	Idempotency   map[string]map[string]IdempotencyRecord `json:"idempotency"`    // callerKey -> idempotencyKey -> record
	ScanHistory   map[string][]ScanRecord                 `json:"scan_history"`
	DepHistory    map[string][]DepSnapshot                `json:"dep_history"`
	NextSeq       int                                     `json:"next_seq"`
	RequestLog    []RequestSeq                            `json:"request_log"`
	AdvHistory    map[string][]AdvEvent                   `json:"adv_history"`
	Acceptances   []Acceptance                            `json:"acceptances"`
}

func newEmptyState() *State {
	return &State{
		FormatVersion: 1,
		UsedTokens:    make(map[string]bool),
		Teams:         make(map[string]*Team),
		Deployments:   make(map[string]*Deployment),
		Releases:      make(map[string]map[string]*Release),
		Advisories:    make(map[string]*Advisory),
		OpenExposures: make(map[string]map[string]*Exposure),
		Plans:         make(map[int]*Plan),
		Idempotency:   make(map[string]map[string]IdempotencyRecord),
		ScanHistory:   make(map[string][]ScanRecord),
		DepHistory:    make(map[string][]DepSnapshot),
		AdvHistory:    make(map[string][]AdvEvent),
	}
}

type Server struct {
	mu       sync.Mutex
	state    *State
	dataFile string
}

func NewServer(dataFile string) (*Server, error) {
	s := &Server{
		state:    newEmptyState(),
		dataFile: dataFile,
	}
	if dataFile != "" {
		if err := os.MkdirAll(filepath.Dir(dataFile), 0755); err != nil {
			return nil, err
		}
		if b, err := os.ReadFile(dataFile); err == nil {
			var st State
			if err := json.Unmarshal(b, &st); err == nil && st.FormatVersion == 1 {
				s.fixMaps(&st)
				s.state = &st
			}
		}
	}
	return s, nil
}

func (s *Server) fixMaps(st *State) {
	if st.UsedTokens == nil {
		st.UsedTokens = make(map[string]bool)
	}
	if st.Teams == nil {
		st.Teams = make(map[string]*Team)
	}
	if st.Deployments == nil {
		st.Deployments = make(map[string]*Deployment)
	}
	if st.Releases == nil {
		st.Releases = make(map[string]map[string]*Release)
	}
	if st.Advisories == nil {
		st.Advisories = make(map[string]*Advisory)
	}
	if st.OpenExposures == nil {
		st.OpenExposures = make(map[string]map[string]*Exposure)
	}
	if st.Plans == nil {
		st.Plans = make(map[int]*Plan)
	}
	if st.Idempotency == nil {
		st.Idempotency = make(map[string]map[string]IdempotencyRecord)
	}
	for _, dep := range st.Deployments {
		for i := range dep.Packages {
			if dep.Packages[i].Ecosystem == "" {
				dep.Packages[i].Ecosystem = EcoPlain
			}
		}
	}
	newReleases := make(map[string]map[string]*Release, len(st.Releases))
	for k, vers := range st.Releases {
		newK := k
		if !strings.Contains(k, "\x00") {
			newK = EcoPlain + "\x00" + k
		}
		if newReleases[newK] == nil {
			newReleases[newK] = make(map[string]*Release, len(vers))
		}
		for v, rel := range vers {
			if rel.Ecosystem == "" {
				rel.Ecosystem = EcoPlain
			}
			newReleases[newK][v] = rel
		}
	}
	st.Releases = newReleases
	for _, adv := range st.Advisories {
		if adv.Ecosystem == "" {
			adv.Ecosystem = EcoPlain
		}
	}
	for _, exps := range st.OpenExposures {
		for _, exp := range exps {
			if exp.Ecosystem == "" {
				exp.Ecosystem = EcoPlain
			}
		}
	}
	for _, pl := range st.Plans {
		for i := range pl.Upgrades {
			if pl.Upgrades[i].Ecosystem == "" {
				pl.Upgrades[i].Ecosystem = EcoPlain
			}
		}
	}
}

func (s *Server) persist() error {
	if s.dataFile == "" {
		return nil
	}
	b, err := json.Marshal(s.state)
	if err != nil {
		return err
	}
	tmp := s.dataFile + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, s.dataFile)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func writeRawJSON(w http.ResponseWriter, status int, raw string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(raw))
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": msg,
		},
	})
}

func errorJSON(code, msg string) string {
	b, _ := json.Marshal(map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": msg,
		},
	})
	return string(b)
}

func (s *Server) authenticate(r *http.Request) (Caller, bool) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return Caller{}, false
	}
	tok := strings.TrimPrefix(auth, "Bearer ")
	if tok == "" {
		return Caller{}, false
	}
	if tok == s.state.FeedToken && s.state.FeedToken != "" {
		return Caller{Kind: "feed"}, true
	}
	if tok == s.state.ScannerToken && s.state.ScannerToken != "" {
		return Caller{Kind: "scanner"}, true
	}
	if tok == s.state.OpsToken && s.state.OpsToken != "" {
		return Caller{Kind: "ops"}, true
	}
	for _, t := range s.state.Teams {
		if t.Token == tok && tok != "" {
			return Caller{Kind: "team", TeamID: t.TeamID}, true
		}
	}
	return Caller{}, false
}

func decodeStrict(body []byte, dst any) error {
	if len(bytes.TrimSpace(body)) == 0 {
		return errors.New("empty body")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func hashBody(body []byte) string {
	h := sha256.Sum256(body)
	return hex.EncodeToString(h[:])
}

func fixByOffset(severity int) int {
	if severity >= 90 {
		return 7
	}
	if severity >= 70 {
		return 30
	}
	if severity >= 40 {
		return 90
	}
	return 180
}

func (s *Server) checkIdempotency(caller Caller, r *http.Request, body []byte) (string, *IdempotencyRecord, bool) {
	key := r.Header.Get("Idempotency-Key")
	if len(key) < 1 || len(key) > 200 {
		return "", nil, false
	}
	ck := caller.Key()
	if m, ok := s.state.Idempotency[ck]; ok {
		if rec, exists := m[key]; exists {
			return key, &rec, true
		}
	}
	return key, nil, true
}

func (s *Server) saveIdempotency(caller Caller, key, method, path string, body []byte, status int, respBody string) {
	ck := caller.Key()
	if s.state.Idempotency[ck] == nil {
		s.state.Idempotency[ck] = make(map[string]IdempotencyRecord)
	}
	s.state.Idempotency[ck][key] = IdempotencyRecord{
		Method:   method,
		Path:     path,
		BodyHash: hashBody(body),
		Status:   status,
		RespBody: respBody,
	}
}

func (s *Server) respondAndSave(w http.ResponseWriter, caller Caller, key, method, path string, body []byte, status int, respObj any) {
	b, _ := json.Marshal(respObj)
	respStr := string(b)
	s.saveIdempotency(caller, key, method, path, body, status, respStr)
	_ = s.persist()
	writeRawJSON(w, status, respStr)
}

func (s *Server) respondErrAndSave(w http.ResponseWriter, caller Caller, key, method, path string, body []byte, status int, code, msg string) {
	respStr := errorJSON(code, msg)
	s.saveIdempotency(caller, key, method, path, body, status, respStr)
	_ = s.persist()
	writeRawJSON(w, status, respStr)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if r.Method == http.MethodGet && path == "/health" {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	if r.Method == http.MethodGet && path == "/dashboard" {
		s.handleDashboard(w, r)
		return
	}
	if r.Method == http.MethodPost && path == "/_test/reset" {
		s.handleReset(w, r)
		return
	}
	if r.Method == http.MethodGet && path == "/_test/export" {
		s.handleExport(w, r)
		return
	}
	if r.Method == http.MethodPost && path == "/_test/import" {
		s.handleImport(w, r)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	caller, ok := s.authenticate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "invalid or missing token")
		return
	}

	switch {
	case r.Method == http.MethodPost && path == "/tokens":
		s.handleTokens(w, r, caller)
	case r.Method == http.MethodPost && path == "/releases":
		s.handleReleases(w, r, caller)
	case r.Method == http.MethodPost && path == "/advisories":
		s.handleCreateAdvisory(w, r, caller)
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/advisories/") && strings.HasSuffix(path, "/amendments"):
		advID := strings.TrimSuffix(strings.TrimPrefix(path, "/advisories/"), "/amendments")
		if advID == "" || strings.Contains(advID, "/") {
			writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		s.handleAmendAdvisory(w, r, caller, advID)
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/advisories/") && strings.HasSuffix(path, "/withdrawal"):
		advID := strings.TrimSuffix(strings.TrimPrefix(path, "/advisories/"), "/withdrawal")
		if advID == "" || strings.Contains(advID, "/") {
			writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		s.handleWithdrawAdvisory(w, r, caller, advID)
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/advisories/") && strings.HasSuffix(path, "/exploited"):
		advID := strings.TrimSuffix(strings.TrimPrefix(path, "/advisories/"), "/exploited")
		if advID == "" || strings.Contains(advID, "/") {
			writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		s.handleAdvisoryExploited(w, r, caller, advID)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/advisories/"):
		advID := strings.TrimPrefix(path, "/advisories/")
		if advID == "" || strings.Contains(advID, "/") {
			writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		s.handleGetAdvisory(w, r, caller, advID)
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/deployments/") && strings.HasSuffix(path, "/scans"):
		depID := strings.TrimSuffix(strings.TrimPrefix(path, "/deployments/"), "/scans")
		if depID == "" || strings.Contains(depID, "/") {
			writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		s.handleScan(w, r, caller, depID)
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/deployments/") && strings.HasSuffix(path, "/changes"):
		depID := strings.TrimSuffix(strings.TrimPrefix(path, "/deployments/"), "/changes")
		if depID == "" || strings.Contains(depID, "/") {
			writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		s.handleDeploymentChange(w, r, caller, depID)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/deployments/"):
		depID := strings.TrimPrefix(path, "/deployments/")
		if depID == "" || strings.Contains(depID, "/") {
			writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		s.handleGetDeployment(w, r, caller, depID)
	case r.Method == http.MethodGet && path == "/exposures":
		s.handleGetExposures(w, r, caller)
	case r.Method == http.MethodPost && path == "/plans":
		s.handleCreatePlan(w, r, caller)
	case r.Method == http.MethodPost && path == "/freezes":
		s.handleCreateFreeze(w, r, caller)
	case r.Method == http.MethodPost && path == "/yanks":
		s.handleCreateYank(w, r, caller)
	case r.Method == http.MethodPost && path == "/acceptances":
		s.handleCreateAcceptance(w, r, caller)
	case r.Method == http.MethodGet && path == "/summary":
		s.handleSummary(w, r, caller)
	default:
		writeError(w, http.StatusNotFound, "not_found", "endpoint not found")
	}
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "cannot read body")
		return
	}
	type resetTeam struct {
		TeamID *string `json:"team_id"`
		Token  *string `json:"token"`
	}
	type resetDep struct {
		DeploymentID *string `json:"deployment_id"`
		TeamID       *string `json:"team_id"`
		Criticality  *int    `json:"criticality"`
		Windows      *[]int  `json:"windows"`
	}
	type resetReq struct {
		Teams        *[]resetTeam `json:"teams"`
		Deployments  *[]resetDep  `json:"deployments"`
		FeedToken    *string      `json:"feed_token"`
		ScannerToken *string      `json:"scanner_token"`
		OpsToken     *string      `json:"ops_token"`
	}
	var req resetReq
	if err := decodeStrict(body, &req); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if req.Teams == nil || req.Deployments == nil || req.FeedToken == nil || req.ScannerToken == nil || req.OpsToken == nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "missing required fields")
		return
	}
	if *req.FeedToken == "" || *req.ScannerToken == "" || *req.OpsToken == "" {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "empty token")
		return
	}
	tokens := map[string]bool{
		*req.FeedToken:    true,
		*req.ScannerToken: true,
		*req.OpsToken:     true,
	}
	if len(tokens) != 3 {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "duplicate tokens")
		return
	}

	newSt := newEmptyState()
	newSt.FeedToken = *req.FeedToken
	newSt.ScannerToken = *req.ScannerToken
	newSt.OpsToken = *req.OpsToken
	newSt.UsedTokens[*req.FeedToken] = true
	newSt.UsedTokens[*req.ScannerToken] = true
	newSt.UsedTokens[*req.OpsToken] = true

	for _, t := range *req.Teams {
		if t.TeamID == nil || t.Token == nil || *t.TeamID == "" || *t.Token == "" || !idRegex.MatchString(*t.TeamID) {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid team")
			return
		}
		if _, dup := newSt.Teams[*t.TeamID]; dup {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "duplicate team_id")
			return
		}
		if newSt.UsedTokens[*t.Token] {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "duplicate token")
			return
		}
		newSt.UsedTokens[*t.Token] = true
		newSt.Teams[*t.TeamID] = &Team{TeamID: *t.TeamID, Token: *t.Token}
	}

	for _, d := range *req.Deployments {
		if d.DeploymentID == nil || d.TeamID == nil || d.Criticality == nil || d.Windows == nil {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "missing deployment fields")
			return
		}
		if !idRegex.MatchString(*d.DeploymentID) {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid deployment_id")
			return
		}
		if _, dup := newSt.Deployments[*d.DeploymentID]; dup {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "duplicate deployment_id")
			return
		}
		if _, ok := newSt.Teams[*d.TeamID]; !ok {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "unknown team_id")
			return
		}
		if *d.Criticality < 1 || *d.Criticality > 5 {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid criticality")
			return
		}
		if len(*d.Windows) == 0 {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "empty windows")
			return
		}
		seenWin := make(map[int]bool)
		wins := make([]int, len(*d.Windows))
		for i, wv := range *d.Windows {
			if wv < 0 || wv > 6 || seenWin[wv] {
				writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid windows")
				return
			}
			seenWin[wv] = true
			wins[i] = wv
		}
		newSt.Deployments[*d.DeploymentID] = &Deployment{
			DeploymentID: *d.DeploymentID,
			TeamID:       *d.TeamID,
			Criticality:  *d.Criticality,
			Windows:      wins,
			Packages:     []DeploymentPackage{},
			LastScanDay:  nil,
		}
	}

	s.mu.Lock()
	s.state = newSt
	_ = s.persist()
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writeJSON(w, http.StatusOK, s.state)
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "cannot read body")
		return
	}
	var st State
	if err := decodeStrict(body, &st); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid export document")
		return
	}
	if st.FormatVersion != 1 || st.FeedToken == "" || st.ScannerToken == "" || st.OpsToken == "" {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid export document")
		return
	}
	s.fixMaps(&st)
	if st.AdvHistory == nil {
		st.AdvHistory = make(map[string][]AdvEvent)
	}
	if st.AsOfFloor < st.HighestDay {
		st.AsOfFloor = st.HighestDay
	}
	seedImportHistory(&st)
	s.mu.Lock()
	s.state = &st
	_ = s.persist()
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTokens(w http.ResponseWriter, r *http.Request, caller Caller) {
	if caller.Kind != "ops" {
		writeError(w, http.StatusForbidden, "forbidden", "ops only")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "cannot read body")
		return
	}
	key, rec, keyOK := s.checkIdempotency(caller, r, body)
	if !keyOK {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key")
		return
	}
	type tokenReq struct {
		Role   *string `json:"role"`
		TeamID *string `json:"team_id"`
		Token  *string `json:"token"`
		Day    *int    `json:"day"`
	}
	var req tokenReq
	if err := decodeStrict(body, &req); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if req.Token == nil || *req.Token == "" || req.Day == nil || *req.Day < 0 {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid token or day")
		return
	}
	hasRole := req.Role != nil
	hasTeam := req.TeamID != nil
	if hasRole == hasTeam {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "must specify exactly one of role or team_id")
		return
	}
	if hasRole && *req.Role != "feed" && *req.Role != "scanner" {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid role")
		return
	}
	if hasTeam && !idRegex.MatchString(*req.TeamID) {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid team_id")
		return
	}

	if rec != nil {
		if rec.Method != r.Method || rec.Path != r.URL.Path || rec.BodyHash != hashBody(body) {
			writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused")
			return
		}
		writeRawJSON(w, rec.Status, rec.RespBody)
		return
	}

	if *req.Day < s.state.HighestDay-14 || (s.state.AsOfFloor > 0 && *req.Day < s.state.AsOfFloor) {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "stale_time", "day is stale")
		return
	}
	if hasTeam {
		if _, ok := s.state.Teams[*req.TeamID]; !ok {
			s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusNotFound, "not_found", "unknown team")
			return
		}
	}
	if s.state.UsedTokens[*req.Token] {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "token_taken", "token already used")
		return
	}

	s.state.UsedTokens[*req.Token] = true
	if *req.Day > s.state.HighestDay {
		s.state.HighestDay = *req.Day
	}
	var resp map[string]any
	if hasRole {
		if *req.Role == "feed" {
			s.state.FeedToken = *req.Token
		} else {
			s.state.ScannerToken = *req.Token
		}
		resp = map[string]any{"token": map[string]any{"role": *req.Role, "day": *req.Day}}
	} else {
		s.state.Teams[*req.TeamID].Token = *req.Token
		resp = map[string]any{"token": map[string]any{"team_id": *req.TeamID, "day": *req.Day}}
	}
	s.respondAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusOK, resp)
}

func (s *Server) handleReleases(w http.ResponseWriter, r *http.Request, caller Caller) {
	if caller.Kind != "feed" {
		writeError(w, http.StatusForbidden, "forbidden", "feed only")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "cannot read body")
		return
	}
	key, rec, keyOK := s.checkIdempotency(caller, r, body)
	if !keyOK {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key")
		return
	}
	type relReq struct {
		Ecosystem *string       `json:"ecosystem"`
		Package   *string       `json:"package"`
		Version   *string       `json:"version"`
		Day       *int          `json:"day"`
		Requires  []Requirement `json:"requires"`
	}
	var req relReq
	if err := decodeStrict(body, &req); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if req.Package == nil || req.Version == nil || req.Day == nil || *req.Day < 0 {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "missing or invalid fields")
		return
	}
	eco := "plain"
	if req.Ecosystem != nil {
		eco = *req.Ecosystem
	}
	if eco != "plain" && eco != "wren" && eco != "heron" && eco != "crane" {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid ecosystem")
		return
	}
	if !pkgRegex.MatchString(*req.Package) {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid package")
		return
	}
	reqV, ok := parseVersionEco(eco, *req.Version)
	if !ok {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid version")
		return
	}

	reqs, okReq := validateRequires(eco, *req.Package, req.Requires)
	if okReq == false {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid requires")
		return
	}

	if rec != nil {
		if rec.Method != r.Method || rec.Path != r.URL.Path || rec.BodyHash != hashBody(body) {
			writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused")
			return
		}
		writeRawJSON(w, rec.Status, rec.RespBody)
		return
	}

	if *req.Day < s.state.HighestDay-14 || (s.state.AsOfFloor > 0 && *req.Day < s.state.AsOfFloor) {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "stale_time", "day is stale")
		return
	}
	relKey := eco + "\x00" + *req.Package
	for existingV := range s.state.Releases[relKey] {
		if ev, ok := parseVersionEco(eco, existingV); ok && cmpVersionEco(ev, reqV) == 0 {
			s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "already_released", "already released")
			return
		}
	}

	if s.state.Releases[relKey] == nil {
		s.state.Releases[relKey] = make(map[string]*Release)
	}
	rel := &Release{Ecosystem: eco, Package: *req.Package, Version: *req.Version, Day: *req.Day, Requires: reqs}
	s.state.Releases[relKey][*req.Version] = rel
	if *req.Day > s.state.HighestDay {
		s.state.HighestDay = *req.Day
	}
	s.respondAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusCreated, map[string]any{"release": rel})
}

func (s *Server) handleCreateAdvisory(w http.ResponseWriter, r *http.Request, caller Caller) {
	if caller.Kind != "feed" {
		writeError(w, http.StatusForbidden, "forbidden", "feed only")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "cannot read body")
		return
	}
	key, rec, keyOK := s.checkIdempotency(caller, r, body)
	if !keyOK {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key")
		return
	}
	type rangeReq struct {
		Introduced *string `json:"introduced"`
		Fixed      *string `json:"fixed"`
	}
	type advReq struct {
		AdvisoryID *string     `json:"advisory_id"`
		Ecosystem  *string     `json:"ecosystem"`
		Package    *string     `json:"package"`
		Ranges     *[]rangeReq `json:"ranges"`
		Severity   *int        `json:"severity"`
		Likelihood *int        `json:"likelihood"`
		Day        *int        `json:"day"`
	}
	var req advReq
	if err := decodeStrict(body, &req); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if req.AdvisoryID == nil || req.Package == nil || req.Ranges == nil || req.Severity == nil || req.Likelihood == nil || req.Day == nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "missing fields")
		return
	}
	eco := EcoPlain
	if req.Ecosystem != nil {
		eco = *req.Ecosystem
	}
	if !validEcosystem(eco) {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid ecosystem")
		return
	}
	if !idRegex.MatchString(*req.AdvisoryID) || !pkgRegex.MatchString(*req.Package) {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid id or package")
		return
	}
	if *req.Day < 0 || *req.Severity < 0 || *req.Severity > 100 || *req.Likelihood < 0 || *req.Likelihood > 1000 {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "out of range")
		return
	}
	if len(*req.Ranges) < 1 || len(*req.Ranges) > 10 {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid ranges count")
		return
	}
	ranges := make([]Range, len(*req.Ranges))
	for i, rr := range *req.Ranges {
		var iv, fv ParsedVersion
		var hasI, hasF bool
		if rr.Introduced != nil {
			v, ok := parseVersionEco(eco, *rr.Introduced)
			if !ok {
				writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid introduced version")
				return
			}
			iv = v
			hasI = true
		}
		if rr.Fixed != nil {
			v, ok := parseVersionEco(eco, *rr.Fixed)
			if !ok {
				writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid fixed version")
				return
			}
			fv = v
			hasF = true
		}
		if hasI && hasF && cmpVersionEco(iv, fv) >= 0 {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "introduced must be older than fixed")
			return
		}
		ranges[i] = Range{Introduced: rr.Introduced, Fixed: rr.Fixed}
	}

	if rec != nil {
		if rec.Method != r.Method || rec.Path != r.URL.Path || rec.BodyHash != hashBody(body) {
			writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused")
			return
		}
		writeRawJSON(w, rec.Status, rec.RespBody)
		return
	}

	if *req.Day < s.state.HighestDay-14 || (s.state.AsOfFloor > 0 && *req.Day < s.state.AsOfFloor) {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "stale_time", "day is stale")
		return
	}
	if _, exists := s.state.Advisories[*req.AdvisoryID]; exists {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "already_exists", "advisory already exists")
		return
	}

	adv := &Advisory{
		AdvisoryID:   *req.AdvisoryID,
		Ecosystem:    eco,
		Package:      *req.Package,
		Ranges:       ranges,
		Severity:     *req.Severity,
		Likelihood:   *req.Likelihood,
		PublishedDay: *req.Day,
		ExploitedDay: nil,
	}
	s.state.Advisories[adv.AdvisoryID] = adv
	seq := s.allocSeq(*req.Day)
	sev := *req.Severity
	s.state.AdvHistory[adv.AdvisoryID] = append(s.state.AdvHistory[adv.AdvisoryID], AdvEvent{
		Kind:     "publish",
		Day:      *req.Day,
		Seq:      seq,
		Ranges:   adv.Ranges,
		Severity: &sev,
	})
	if *req.Day > s.state.HighestDay {
		s.state.HighestDay = *req.Day
	}

	// Open exposures for any deployment currently running this package at an exposed version
	for _, dep := range s.state.Deployments {
		for _, dp := range dep.Packages {
			if dp.Ecosystem == adv.Ecosystem && dp.Package == adv.Package {
				v, _ := parseVersionEco(dp.Ecosystem, dp.Version)
				if advExposed(adv, v) {
					if s.state.OpenExposures[dep.DeploymentID] == nil {
						s.state.OpenExposures[dep.DeploymentID] = make(map[string]*Exposure)
					}
					viaMap := computeVia(dep.Packages, s.state.Releases)
					s.state.OpenExposures[dep.DeploymentID][adv.AdvisoryID] = &Exposure{
						DeploymentID: dep.DeploymentID,
						AdvisoryID:   adv.AdvisoryID,
						Package:      adv.Package,
						Ecosystem:    adv.Ecosystem,
						Version:      dp.Version,
						Via:          viaMap[adv.Ecosystem+"\x00"+adv.Package],
						OpenedDay:    *req.Day,
						FixBy:        *req.Day + fixByOffset(adv.Severity),
					}
				}
				break
			}
		}
	}

	s.respondAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusCreated, map[string]any{"advisory": adv})
}

func advExposed(adv *Advisory, v ParsedVersion) bool {
	for _, rg := range adv.Ranges {
		if rg.containsEco(v.Eco, v) {
			return true
		}
	}
	return false
}

func (s *Server) handleAdvisoryExploited(w http.ResponseWriter, r *http.Request, caller Caller, advID string) {
	if caller.Kind != "feed" {
		writeError(w, http.StatusForbidden, "forbidden", "feed only")
		return
	}
	adv, ok := s.state.Advisories[advID]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "advisory not found")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "cannot read body")
		return
	}
	key, rec, keyOK := s.checkIdempotency(caller, r, body)
	if !keyOK {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key")
		return
	}
	type expReq struct {
		Day   *int `json:"day"`
		Since *int `json:"since"`
	}
	var req expReq
	if err := decodeStrict(body, &req); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if req.Day == nil || *req.Day < 0 {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid day")
		return
	}
	if req.Since != nil && (*req.Since < 0 || *req.Since > *req.Day) {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid since")
		return
	}

	if rec != nil {
		if rec.Method != r.Method || rec.Path != r.URL.Path || rec.BodyHash != hashBody(body) {
			writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused")
			return
		}
		writeRawJSON(w, rec.Status, rec.RespBody)
		return
	}

	if *req.Day < s.state.HighestDay-14 || (s.state.AsOfFloor > 0 && *req.Day < s.state.AsOfFloor) {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "stale_time", "day is stale")
		return
	}
	if adv.WithdrawnDay != nil {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "withdrawn", "advisory is withdrawn")
		return
	}
	if adv.ExploitedDay != nil {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "already_exploited", "already exploited")
		return
	}
	if req.Since != nil && *req.Since < adv.PublishedDay {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "before_publication", "since is before publication")
		return
	}

	d := *req.Day
	if req.Since != nil {
		d = *req.Since
	}
	adv.ExploitedDay = &d
	seq := s.allocSeq(*req.Day)
	s.state.AdvHistory[advID] = append(s.state.AdvHistory[advID], AdvEvent{
		Kind:         "exploited",
		Day:          *req.Day,
		Seq:          seq,
		ExploitedDay: &d,
	})
	if *req.Day > s.state.HighestDay {
		s.state.HighestDay = *req.Day
	}
	s.respondAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusOK, map[string]any{"advisory": adv})
}

func (s *Server) handleGetAdvisory(w http.ResponseWriter, r *http.Request, caller Caller, advID string) {
	if caller.Kind != "ops" {
		writeError(w, http.StatusForbidden, "forbidden", "ops only")
		return
	}
	adv, ok := s.state.Advisories[advID]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "advisory not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"advisory": adv})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request, caller Caller, depID string) {
	if caller.Kind != "scanner" {
		writeError(w, http.StatusForbidden, "forbidden", "scanner only")
		return
	}
	dep, ok := s.state.Deployments[depID]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "deployment not found")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "cannot read body")
		return
	}
	key, rec, keyOK := s.checkIdempotency(caller, r, body)
	if !keyOK {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key")
		return
	}
	type pkgReq struct {
		Ecosystem *string `json:"ecosystem"`
		Package   *string `json:"package"`
		Version   *string `json:"version"`
	}
	type scanReq struct {
		Day      *int      `json:"day"`
		Packages *[]pkgReq `json:"packages"`
	}
	var req scanReq
	if err := decodeStrict(body, &req); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if req.Day == nil || *req.Day < 0 || req.Packages == nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid day or packages")
		return
	}
	seenPkg := make(map[string]bool)
	pkgs := make([]DeploymentPackage, len(*req.Packages))
	for i, pr := range *req.Packages {
		eco := EcoPlain
		if pr.Ecosystem != nil {
			eco = *pr.Ecosystem
		}
		if !validEcosystem(eco) {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid ecosystem")
			return
		}
		if pr.Package == nil || pr.Version == nil || !pkgRegex.MatchString(*pr.Package) {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid package")
			return
		}
		if _, ok := parseVersionEco(eco, *pr.Version); !ok {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid version")
			return
		}
		k := eco + "\x00" + *pr.Package
		if seenPkg[k] {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "duplicate package")
			return
		}
		seenPkg[k] = true
		pkgs[i] = DeploymentPackage{Ecosystem: eco, Package: *pr.Package, Version: *pr.Version}
	}

	if rec != nil {
		if rec.Method != r.Method || rec.Path != r.URL.Path || rec.BodyHash != hashBody(body) {
			writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused")
			return
		}
		writeRawJSON(w, rec.Status, rec.RespBody)
		return
	}

	if *req.Day < s.state.HighestDay-14 || (s.state.AsOfFloor > 0 && *req.Day < s.state.AsOfFloor) {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "stale_time", "day is stale")
		return
	}
	for _, p := range pkgs {
		relKey := p.Ecosystem + "\x00" + p.Package
		pv, _ := parseVersionEco(p.Ecosystem, p.Version)
		found := false
		for existingV := range s.state.Releases[relKey] {
			if ev, ok := parseVersionEco(p.Ecosystem, existingV); ok && cmpVersionEco(ev, pv) == 0 {
				found = true
				break
			}
		}
		if !found {
			s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "unknown_release", "unknown release")
			return
		}
	}

	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].Ecosystem != pkgs[j].Ecosystem {
			return pkgs[i].Ecosystem < pkgs[j].Ecosystem
		}
		return pkgs[i].Package < pkgs[j].Package
	})
	d := *req.Day
	if dep.LastScanDay == nil || d > *dep.LastScanDay {
		dep.LastScanDay = &d
		dep.Packages = pkgs
	}
	seq := s.allocSeq(d)
	s.state.ScanHistory[depID] = append(s.state.ScanHistory[depID], ScanRecord{Day: d, Seq: seq, Packages: pkgs})
	if len(s.state.DepHistory[depID]) == 0 {
		recordDepSnapshot(s.state, depID, d, dep.Criticality, dep.Windows)
	}
	if d > s.state.HighestDay {
		s.state.HighestDay = d
	}
	s.recomputeOpenExposures()

	s.respondAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusOK, map[string]any{"deployment": dep})
}

func (s *Server) handleGetDeployment(w http.ResponseWriter, r *http.Request, caller Caller, depID string) {
	if caller.Kind != "ops" && caller.Kind != "team" {
		writeError(w, http.StatusForbidden, "forbidden", "forbidden")
		return
	}
	dep, ok := s.state.Deployments[depID]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "deployment not found")
		return
	}
	if caller.Kind == "team" && dep.TeamID != caller.TeamID {
		writeError(w, http.StatusNotFound, "not_found", "deployment not found")
		return
	}
	asOfStr := r.URL.Query().Get("as_of")
	asOf, asOfPresent, asOfOK := parseAsOfValue(asOfStr, s.state.AsOfFloor, s.state.HighestDay)
	if asOfPresent && asOfOK == false {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid as_of")
		return
	}
	if asOfPresent {
		depAsOf := deploymentAsOf(s.state, dep, asOf)
		if depAsOf == nil {
			writeError(w, http.StatusNotFound, "not_found", "deployment not found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deployment": depAsOf})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deployment": dep})
}

func (s *Server) handleDeploymentChange(w http.ResponseWriter, r *http.Request, caller Caller, depID string) {
	if caller.Kind != "ops" {
		writeError(w, http.StatusForbidden, "forbidden", "ops only")
		return
	}
	dep, ok := s.state.Deployments[depID]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "deployment not found")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "cannot read body")
		return
	}
	key, rec, keyOK := s.checkIdempotency(caller, r, body)
	if !keyOK {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key")
		return
	}
	type changeReq struct {
		Day         *int   `json:"day"`
		Criticality *int   `json:"criticality"`
		Windows     *[]int `json:"windows"`
	}
	var req changeReq
	if err := decodeStrict(body, &req); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if req.Day == nil || *req.Day < 0 || (req.Criticality == nil && req.Windows == nil) {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid change request")
		return
	}
	if req.Criticality != nil && (*req.Criticality < 1 || *req.Criticality > 5) {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid criticality")
		return
	}
	var wins []int
	if req.Windows != nil {
		if len(*req.Windows) == 0 {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "empty windows")
			return
		}
		seen := make(map[int]bool)
		wins = make([]int, len(*req.Windows))
		for i, wv := range *req.Windows {
			if wv < 0 || wv > 6 || seen[wv] {
				writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid windows")
				return
			}
			seen[wv] = true
			wins[i] = wv
		}
	}

	if rec != nil {
		if rec.Method != r.Method || rec.Path != r.URL.Path || rec.BodyHash != hashBody(body) {
			writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused")
			return
		}
		writeRawJSON(w, rec.Status, rec.RespBody)
		return
	}

	if *req.Day < s.state.HighestDay-14 || (s.state.AsOfFloor > 0 && *req.Day < s.state.AsOfFloor) {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "stale_time", "day is stale")
		return
	}

	if req.Criticality != nil {
		dep.Criticality = *req.Criticality
	}
	if req.Windows != nil {
		dep.Windows = wins
	}
	recordDepSnapshot(s.state, depID, *req.Day, dep.Criticality, dep.Windows)
	if *req.Day > s.state.HighestDay {
		s.state.HighestDay = *req.Day
	}
	s.respondAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusOK, map[string]any{"deployment": dep})
}

func (s *Server) handleGetExposures(w http.ResponseWriter, r *http.Request, caller Caller) {
	if caller.Kind != "ops" && caller.Kind != "team" {
		writeError(w, http.StatusForbidden, "forbidden", "forbidden")
		return
	}
	q := r.URL.Query()
	filterDep := q.Get("deployment_id")
	if filterDep != "" {
		dep, ok := s.state.Deployments[filterDep]
		if !ok || (caller.Kind == "team" && dep.TeamID != caller.TeamID) {
			writeError(w, http.StatusNotFound, "not_found", "deployment not found")
			return
		}
	}
	limit := 100
	if lStr := q.Get("limit"); lStr != "" {
		l, err := strconv.Atoi(lStr)
		if err != nil || l < 1 || l > 500 {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid limit")
			return
		}
		limit = l
	}
	afterDep, afterAdv := "", ""
	hasAfter := false
	if aStr := q.Get("after"); aStr != "" {
		parts := strings.Split(aStr, "/")
		if len(parts) != 2 || !idRegex.MatchString(parts[0]) || !idRegex.MatchString(parts[1]) {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid after")
			return
		}
		afterDep, afterAdv = parts[0], parts[1]
		hasAfter = true
	}

	asOfStr := q.Get("as_of")
	asOf, asOfPresent, asOfOK := parseAsOfValue(asOfStr, s.state.AsOfFloor, s.state.HighestDay)
	if asOfPresent && !asOfOK {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid as_of")
		return
	}
	known, knownPresent, knownOK := parseKnownValue(q.Get("known"), asOfPresent, asOf, s.state.AsOfFloor, s.state.HighestDay)
	if knownPresent && !knownOK {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid known")
		return
	}
	maxSeq := math.MaxInt
	if knownPresent {
		maxSeq = maxSeqForKnown(s.state, known)
	}

	type expView struct {
		DeploymentID  string   `json:"deployment_id"`
		AdvisoryID    string   `json:"advisory_id"`
		Ecosystem     string   `json:"ecosystem"`
		Package       string   `json:"package"`
		Version       string   `json:"version"`
		OpenedDay     int      `json:"opened_day"`
		FixBy         int      `json:"fix_by"`
		Exploited     bool     `json:"exploited"`
		Overdue       bool     `json:"overdue"`
		AcceptedUntil *int     `json:"accepted_until"`
		Via           []string `json:"via"`
	}

	var list []*Exposure
	src := s.state.OpenExposures
	if asOfPresent {
		src = make(map[string]map[string]*Exposure)
		for _, exp := range exposuresAt(s.state, asOf, maxSeq) {
			if src[exp.DeploymentID] == nil {
				src[exp.DeploymentID] = make(map[string]*Exposure)
			}
			src[exp.DeploymentID][exp.AdvisoryID] = exp
		}
	}
	for depID, m := range src {
		if filterDep != "" && depID != filterDep {
			continue
		}
		dep := s.state.Deployments[depID]
		if caller.Kind == "team" && dep.TeamID != caller.TeamID {
			continue
		}
		for _, exp := range m {
			if hasAfter {
				if exp.DeploymentID < afterDep || (exp.DeploymentID == afterDep && exp.AdvisoryID <= afterAdv) {
					continue
				}
			}
			list = append(list, exp)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].DeploymentID != list[j].DeploymentID {
			return list[i].DeploymentID < list[j].DeploymentID
		}
		return list[i].AdvisoryID < list[j].AdvisoryID
	})

	hasMore := false
	if len(list) > limit {
		hasMore = true
		list = list[:limit]
	}
	dayRead := s.state.HighestDay
	if asOfPresent {
		dayRead = asOf
	}
	out := make([]expView, len(list))
	for i, exp := range list {
		_, _, _, _, expDay := advStateAt(s.state, exp.AdvisoryID, dayRead, maxSeq)
		exploited := expDay != nil && *expDay <= dayRead
		accUntil := acceptedUntilAt(s.state, exp.DeploymentID, exp.AdvisoryID, dayRead, maxSeq)
		overdue := dayRead > exp.FixBy && accUntil == nil
		out[i] = expView{
			DeploymentID:  exp.DeploymentID,
			AdvisoryID:    exp.AdvisoryID,
			Ecosystem:     exp.Ecosystem,
			Package:       exp.Package,
			Version:       exp.Version,
			OpenedDay:     exp.OpenedDay,
			FixBy:         exp.FixBy,
			Via:           exp.Via,
			Exploited:     exploited,
			Overdue:       overdue,
			AcceptedUntil: accUntil,
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"exposures": out,
		"has_more":  hasMore,
	})
}

func (s *Server) exposureWeight(exp *Exposure, day int) int {
	if acceptedUntilAt(s.state, exp.DeploymentID, exp.AdvisoryID, day, math.MaxInt) != nil {
		return 0
	}
	dep := s.state.Deployments[exp.DeploymentID]
	adv := s.state.Advisories[exp.AdvisoryID]
	w := dep.Criticality * adv.Severity
	if adv.ExploitedDay != nil && *adv.ExploitedDay <= day {
		w *= 10
	}
	if day > exp.FixBy {
		w *= 5
	}
	return w
}

func (s *Server) handleCreatePlan(w http.ResponseWriter, r *http.Request, caller Caller) {
	if caller.Kind != "ops" {
		writeError(w, http.StatusForbidden, "forbidden", "ops only")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "cannot read body")
		return
	}
	key, rec, keyOK := s.checkIdempotency(caller, r, body)
	if !keyOK {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key")
		return
	}
	type planReq struct {
		Day   *int `json:"day"`
		Slots *int `json:"slots"`
	}
	var req planReq
	if err := decodeStrict(body, &req); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if req.Day == nil || *req.Day < 0 || req.Slots == nil || *req.Slots < 0 || *req.Slots > 1000 {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid day or slots")
		return
	}

	if rec != nil {
		if rec.Method != r.Method || rec.Path != r.URL.Path || rec.BodyHash != hashBody(body) {
			writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused")
			return
		}
		writeRawJSON(w, rec.Status, rec.RespBody)
		return
	}

	if *req.Day < s.state.HighestDay-14 || (s.state.AsOfFloor > 0 && *req.Day < s.state.AsOfFloor) {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "stale_time", "day is stale")
		return
	}
	if _, exists := s.state.Plans[*req.Day]; exists {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "already_planned", "already planned")
		return
	}

	day := *req.Day
	slots := *req.Slots
	upgrades := s.buildPlan(day, slots)
	plan := &Plan{
		Day:      day,
		Slots:    slots,
		Upgrades: upgrades,
	}
	s.state.Plans[day] = plan
	if day > s.state.HighestDay {
		s.state.HighestDay = day
	}
	s.respondAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusCreated, map[string]any{"plan": plan})
}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request, caller Caller) {
	if caller.Kind != "ops" {
		writeError(w, http.StatusForbidden, "forbidden", "ops only")
		return
	}
	day := s.state.HighestDay
	asOfStr := r.URL.Query().Get("as_of")
	asOf, asOfPresent, asOfOK := parseAsOfValue(asOfStr, s.state.AsOfFloor, s.state.HighestDay)
	if asOfPresent && asOfOK == false {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid as_of")
		return
	}
	if asOfPresent {
		day = asOf
	}
	openCount := 0
	overdueCount := 0
	exploitedCount := 0
	risk := 0
	src := s.state.OpenExposures
	if asOfPresent {
		src = make(map[string]map[string]*Exposure)
		for _, exp := range exposuresAsOf(s.state, asOf) {
			if src[exp.DeploymentID] == nil {
				src[exp.DeploymentID] = make(map[string]*Exposure)
			}
			src[exp.DeploymentID][exp.AdvisoryID] = exp
		}
	}
	for _, m := range src {
		for _, exp := range m {
			openCount++
			if day > exp.FixBy {
				overdueCount++
			}
			adv := s.state.Advisories[exp.AdvisoryID]
			if adv != nil && adv.ExploitedDay != nil && (asOfPresent == false || *adv.ExploitedDay <= asOf) {
				exploitedCount++
			}
			if asOfPresent {
				dep := s.state.Deployments[exp.DeploymentID]
				crit, _ := critWindowsAt(s.state, dep, asOf)
				risk += exposureWeightAt(exp, adv, crit, asOf)
			} else {
				risk += s.exposureWeight(exp, day)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"day":            day,
		"open_exposures": openCount,
		"overdue":        overdueCount,
		"exploited_open": exploitedCount,
		"risk":           risk,
	})
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	dataDir := os.Getenv("DATA_DIR")
	if dataDir == "" {
		dataDir = "/data"
	}
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		dataDir = "./data"
	}
	srv, err := NewServer(filepath.Join(dataDir, "state.json"))
	if err != nil {
		log.Fatalf("init server: %v", err)
	}
	log.Printf("Exposure service listening on :%s", port)
	if err := http.ListenAndServe(":"+port, srv); err != nil {
		log.Fatalf("listen: %v", err)
	}
}

func (s *Server) handleCreateFreeze(w http.ResponseWriter, r *http.Request, caller Caller) {
	if caller.Kind != "team" && caller.Kind != "ops" {
		writeError(w, http.StatusForbidden, "forbidden", "team or ops only")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "cannot read body")
		return
	}
	key, rec, keyOK := s.checkIdempotency(caller, r, body)
	if !keyOK {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key")
		return
	}
	type freezeReq struct {
		DeploymentID *string `json:"deployment_id"`
		From         *int    `json:"from"`
		Until        *int    `json:"until"`
		Day          *int    `json:"day"`
	}
	var req freezeReq
	if err := decodeStrict(body, &req); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if req.DeploymentID == nil || req.From == nil || req.Until == nil || req.Day == nil ||
		*req.Day < 0 || *req.From < *req.Day || *req.Until < *req.From {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "missing or invalid fields")
		return
	}
	if rec != nil {
		if rec.Method != r.Method || rec.Path != r.URL.Path || rec.BodyHash != hashBody(body) {
			writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused")
			return
		}
		writeRawJSON(w, rec.Status, rec.RespBody)
		return
	}
	if *req.Day < s.state.HighestDay-14 || (s.state.AsOfFloor > 0 && *req.Day < s.state.AsOfFloor) {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "stale_time", "day is stale")
		return
	}
	dep, ok := s.state.Deployments[*req.DeploymentID]
	if !ok || (caller.Kind == "team" && dep.TeamID != caller.TeamID) {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusNotFound, "not_found", "deployment not found")
		return
	}
	freeze := Freeze{
		DeploymentID: *req.DeploymentID,
		From:         *req.From,
		Until:        *req.Until,
		Day:          *req.Day,
	}
	dep.Freezes = append(dep.Freezes, freeze)
	if *req.Day > s.state.HighestDay {
		s.state.HighestDay = *req.Day
	}
	s.respondAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusCreated, map[string]any{"freeze": freeze})
}
func (s *Server) handleCreateYank(w http.ResponseWriter, r *http.Request, caller Caller) {
	if caller.Kind != "feed" {
		writeError(w, http.StatusForbidden, "forbidden", "feed only")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "cannot read body")
		return
	}
	key, rec, keyOK := s.checkIdempotency(caller, r, body)
	if !keyOK {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key")
		return
	}
	type yankReq struct {
		Ecosystem *string `json:"ecosystem"`
		Package   *string `json:"package"`
		Version   *string `json:"version"`
		Day       *int    `json:"day"`
	}
	var req yankReq
	if err := decodeStrict(body, &req); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	eco := EcoPlain
	if req.Ecosystem != nil {
		eco = *req.Ecosystem
	}
	if req.Package == nil || req.Version == nil || req.Day == nil || *req.Day < 0 || !validEcosystem(eco) {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "missing or invalid fields")
		return
	}
	reqVer, ok := parseVersionEco(eco, *req.Version)
	if !ok {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid version")
		return
	}
	if rec != nil {
		if rec.Method != r.Method || rec.Path != r.URL.Path || rec.BodyHash != hashBody(body) {
			writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused")
			return
		}
		writeRawJSON(w, rec.Status, rec.RespBody)
		return
	}
	if *req.Day < s.state.HighestDay-14 || (s.state.AsOfFloor > 0 && *req.Day < s.state.AsOfFloor) {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "stale_time", "day is stale")
		return
	}
	rels := s.state.Releases[eco+"\x00"+*req.Package]
	var target *Release
	for _, rel := range rels {
		if rel == nil {
			continue
		}
		rv, ok := parseVersionEco(eco, rel.Version)
		if !ok {
			continue
		}
		if cmpVersionEco(rv, reqVer) == 0 {
			target = rel
			break
		}
	}
	if target == nil {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "unknown_release", "release not found")
		return
	}
	if target.Yanked {
		s.respondErrAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusConflict, "already_yanked", "release already yanked")
		return
	}
	target.Yanked = true
	if *req.Day > s.state.HighestDay {
		s.state.HighestDay = *req.Day
	}
	yank := Yank{
		Ecosystem: eco,
		Package:   *req.Package,
		Version:   target.Version,
		Day:       *req.Day,
	}
	s.respondAndSave(w, caller, key, r.Method, r.URL.Path, body, http.StatusOK, map[string]any{"yank": yank})
}
func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(dashboardHTML))
}

const dashboardHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Exposure dashboard</title>
</head>
<body>
<h1>Exposure dashboard</h1>
<label>Token <input type="text" data-testid="dashboard-token"></label>
<button type="button" data-testid="dashboard-open">Open</button>
<button type="button" data-testid="dashboard-refresh">Refresh</button>
<p data-testid="dashboard-error" hidden></p>
<div id="fleet" hidden>
<div>Day: <span data-testid="summary-day"></span></div>
<div>Open exposures: <span data-testid="summary-open-exposures"></span></div>
<div>Overdue: <span data-testid="summary-overdue"></span></div>
<div>Exploited open: <span data-testid="summary-exploited-open"></span></div>
<div>Risk: <span data-testid="summary-risk"></span></div>
<label>Ecosystem
<select data-testid="exposures-ecosystem">
<option value="">Every ecosystem</option>
<option value="plain">plain</option>
<option value="wren">wren</option>
<option value="heron">heron</option>
<option value="crane">crane</option>
</select>
</label>
<div data-testid="exposures"></div>
</div>
<script>
var allExposures = [];
function rowHTML(e) {
var id = "exposure-" + e.deployment_id + "/" + e.advisory_id;
var st = e.exploited ? "exploited" : (e.overdue ? "overdue" : "open");
return '<div data-testid="' + id + '">' +
'<span data-testid="' + id + '-package">' + e.ecosystem + " " + e.package + "</span>" +
'<span data-testid="' + id + '-version">' + e.version + "</span>" +
'<span data-testid="' + id + '-due">' + e.fix_by + "</span>" +
'<span data-testid="' + id + '-state">' + st + "</span>" +
"</div>";
}
function renderRows() {
var eco = document.querySelector('[data-testid="exposures-ecosystem"]').value;
var box = document.querySelector('[data-testid="exposures"]');
var html = "";
var n = 0;
for (var i = 0; i < allExposures.length && n < 50; i++) {
var e = allExposures[i];
if (eco !== "" && e.ecosystem !== eco) { continue; }
html += rowHTML(e);
n++;
}
box.innerHTML = html;
}
function setText(id, v) {
var el = document.querySelector('[data-testid="' + id + '"]');
if (el) { el.textContent = String(v); }
}
async function load() {
var token = document.querySelector('[data-testid="dashboard-token"]').value;
var errEl = document.querySelector('[data-testid="dashboard-error"]');
var fleet = document.getElementById("fleet");
var headers = {"Authorization": "Bearer " + token};
try {
var sres = await fetch("/summary", {headers: headers});
var eres = await fetch("/exposures?limit=500", {headers: headers});
if (!sres.ok || !eres.ok) { throw new Error("not ok"); }
var s = await sres.json();
var ej = await eres.json();
setText("summary-day", s.day);
setText("summary-open-exposures", s.open_exposures);
setText("summary-overdue", s.overdue);
setText("summary-exploited-open", s.exploited_open);
setText("summary-risk", s.risk);
allExposures = ej.exposures || [];
renderRows();
errEl.hidden = true;
errEl.textContent = "";
fleet.hidden = false;
} catch (err) {
fleet.hidden = true;
errEl.textContent = "Could not open the dashboard with this token.";
errEl.hidden = false;
}
}
document.querySelector('[data-testid="dashboard-open"]').addEventListener("click", load);
document.querySelector('[data-testid="dashboard-refresh"]').addEventListener("click", load);
document.querySelector('[data-testid="exposures-ecosystem"]').addEventListener("change", renderRows);
</script>
</body>
</html>
`
