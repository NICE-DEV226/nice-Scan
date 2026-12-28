package hacker

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// runState snapshots the evidence base an action ran against, so a later
// dispatch can tell whether the ground moved: require-origin upgrades and
// newly captured credentials/sessions are the two signals that justify a
// revisit.
type runState struct {
	gradeSig string
	creds    int
	sessions int
	// armed records whether a proven session identity existed at dispatch
	// time. kb.sessions stays empty in practice (AddSession has no
	// callers), so the session signal is the verified auth capabilities
	// plus the live SessionManager — not a slice length.
	armed bool
}

// sessionArmed reports whether the run holds a proven identity: a
// verified admin/session capability, a verified token, or live material
// in the SessionManager (cookies from a differential-confirmed login,
// a validated JWT). Hints don't count — revisiting on unproven auth
// would replay probes against a session that may not exist.
func sessionArmed(kb *Knowledge) bool {
	if kb.HasVerifiedCapability("has_admin_session") ||
		kb.HasVerifiedCapability("has_token") ||
		kb.Session.HasSession() {
		return true
	}
	return false
}

type Planner struct {
	mu          sync.Mutex
	actions     []Action
	done        map[string]bool
	runs        map[string]int
	lastRun     map[string]runState
	destructive bool
	trace       []Decision
	finished    bool
}

func NewPlanner(actions ...Action) *Planner {
	sorted := make([]Action, len(actions))
	copy(sorted, actions)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Metadata().Priority < sorted[j].Metadata().Priority
	})
	return &Planner{
		actions: sorted,
		done:    make(map[string]bool),
		runs:    make(map[string]int),
		lastRun: make(map[string]runState),
	}
}

// AllowDestructive records the operator's --destructive consent. Without
// it the planner withholds every action flagged Destructive at dispatch
// time — registering or spawning such an action is not consent.
func (p *Planner) AllowDestructive(allowed bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.destructive = allowed
}

func (p *Planner) AddAction(a Action) {
	p.mu.Lock()
	defer p.mu.Unlock()
	name := a.Metadata().Name
	if p.done[name] {
		return
	}
	for _, existing := range p.actions {
		if existing.Metadata().Name == name {
			return
		}
	}
	p.actions = append(p.actions, a)
	sort.Slice(p.actions, func(i, j int) bool {
		return p.actions[i].Metadata().Priority < p.actions[j].Metadata().Priority
	})
}

// RecordDecision appends a verdict the planner itself did not produce —
// chain actions executed outside NextAction, actions spawned mid-run. The
// brain owns those events; the trace keeps one chronological trail.
func (p *Planner) RecordDecision(d Decision) {
	if p == nil {
		return
	}
	if d.At.IsZero() {
		d.At = time.Now()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.trace = append(p.trace, d)
}

// LastDecision returns the most recent trace entry — the ran verdict a
// dispatch just recorded — so the brain can stream it live without
// reaching into the trace.
func (p *Planner) LastDecision() (Decision, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.trace) == 0 {
		return Decision{}, false
	}
	return p.trace[len(p.trace)-1], true
}

// ActionRequirementsMet implements the capability gating for an action:
// ordinary actions run on any known capability (hints included — they may
// guide read-only same-target probing), while sensitive actions (credential
// brute force, uploads, session takeover) unlock only from verified-origin
// capabilities backed by executed evidence.
func ActionRequirementsMet(meta ActionMetadata, capMap map[string]bool, verifiedCapMap map[string]bool) bool {
	for _, req := range meta.Requires {
		if meta.Sensitive {
			if !verifiedCapMap[req] {
				return false
			}
		} else if !capMap[req] {
			return false
		}
	}
	return true
}

// requireVerdicts splits an action's Requires into the capabilities that
// satisfy the action's sensitivity rule and the ones that do not, with the
// origin backing each — the evidence half of a Decision.
func requireVerdicts(meta ActionMetadata, states map[string]string) (missing []string, evidence map[string]string) {
	for _, req := range meta.Requires {
		origin, ok := states[req]
		satisfied := ok && (!meta.Sensitive || origin == OriginVerified)
		if evidence == nil {
			evidence = make(map[string]string, len(meta.Requires))
		}
		if ok {
			evidence[req] = origin
		}
		if !satisfied {
			missing = append(missing, req)
		}
	}
	return missing, evidence
}

// originConfidence maps an evidence grade to [0,1] — the same ladder the
// EGATS literature uses (speculative/plausible/confirmed/verified),
// expressed in the origin vocabulary this engine already enforces.
func originConfidence(origin string) float64 {
	switch origin {
	case OriginVerified:
		return 1.0
	case OriginObserved:
		return 0.6
	case OriginHint:
		return 0.3
	}
	return 0.0
}

// actionScore ranks a runnable action by the weakest link of its
// requirements: min(), never mean() — a hint in the middle of a require
// chain caps the whole action's confidence. An action with no requires is
// always runnable and scores 1.0; priority remains the tiebreaker, so
// equal scores reproduce the historical phase order exactly.
func actionScore(meta ActionMetadata, states map[string]string) float64 {
	if len(meta.Requires) == 0 {
		return 1.0
	}
	score := 1.0
	for _, req := range meta.Requires {
		if c := originConfidence(states[req]); c < score {
			score = c
		}
	}
	return score
}

// gradeSignature fingerprints the origin grade of every require, sorted
// for determinism. Origins only ever upgrade (AddCapability never
// downgrades), so any signature change is new evidence — never noise.
func gradeSignature(requires []string, states map[string]string) string {
	if len(requires) == 0 {
		return ""
	}
	names := append([]string(nil), requires...)
	sort.Strings(names)
	var b strings.Builder
	for _, r := range names {
		b.WriteString(r)
		b.WriteByte('=')
		b.WriteString(strconv.Itoa(originRank(states[r])))
		b.WriteByte(';')
	}
	return b.String()
}

// revisitEligible reports whether a once-run action deserves its single
// second pass: it must be Revisitable, non-destructive, have run exactly
// once, and the evidence under it must have moved — a require's origin
// upgraded or a credential/session arrived since. Anything less is the
// same run replayed, which the dedupe ledger would only repeat.
func (p *Planner) revisitEligible(meta ActionMetadata, states map[string]string, kb *Knowledge) bool {
	if !meta.Revisitable || meta.Destructive || p.runs[meta.Name] != 1 {
		return false
	}
	st, ok := p.lastRun[meta.Name]
	if !ok {
		return false
	}
	if st.gradeSig != gradeSignature(meta.Requires, states) {
		return true
	}
	if len(kb.GetCredentials()) > st.creds || len(kb.GetSessions()) > st.sessions {
		return true
	}
	// A session landing after the first pass is the strongest revisit
	// signal there is: the same probes now ride proven auth.
	return sessionArmed(kb) && !st.armed
}

func (p *Planner) NextAction(kb *Knowledge) Action {
	p.mu.Lock()
	defer p.mu.Unlock()

	states := capStates(kb)
	capMap, verifiedCapMap := mapsFromStates(states)

	// Evidence-weighted selection: among runnable actions, dispatch the
	// one whose requirements rest on the strongest proof. Ties keep the
	// priority-sorted order (the slice is already sorted, strict > keeps
	// the earliest). A Revisitable action that already ran re-enters the
	// pool only when revisitEligible says the evidence moved.
	var best Action
	bestScore := -1.0
	bestRevisit := false
	for _, a := range p.actions {
		revisiting, ok := p.dispatchable(a, states, capMap, verifiedCapMap, kb)
		if !ok {
			continue
		}
		if score := actionScore(a.Metadata(), states); score > bestScore {
			bestScore = score
			best = a
			bestRevisit = revisiting
		}
	}
	if best == nil {
		return nil
	}
	p.dispatch(best, bestRevisit, states, "planner", kb)
	return best
}

// Claim dispatches the action an external decider named, subject to the
// SAME eligibility rules NextAction applies: requirements met at the
// action's own sensitivity, destructive consent, and the single bounded
// revisit. A name that fails any check — unknown, blocked, done,
// destructive without consent — returns nil so the caller falls back to
// deterministic order; the chooser can pick from the menu, never break it.
func (p *Planner) Claim(name string, kb *Knowledge) Action {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	states := capStates(kb)
	capMap, verifiedCapMap := mapsFromStates(states)
	for _, a := range p.actions {
		if a.Metadata().Name != name {
			continue
		}
		revisiting, ok := p.dispatchable(a, states, capMap, verifiedCapMap, kb)
		if !ok {
			return nil
		}
		p.dispatch(a, revisiting, states, "chooser", kb)
		return a
	}
	return nil
}

// dispatchable reports whether action a may be dispatched right now:
// not done (or revisit-eligible), consent-covered when destructive, and
// requirements met at its sensitivity. The revisiting flag distinguishes
// a bounded second pass from a first run for the trace.
func (p *Planner) dispatchable(a Action, states map[string]string, capMap, verifiedCapMap map[string]bool, kb *Knowledge) (revisiting bool, ok bool) {
	meta := a.Metadata()
	if p.done[meta.Name] {
		if !p.revisitEligible(meta, states, kb) {
			return false, false
		}
		revisiting = true
	}
	if meta.Destructive && !p.destructive {
		return false, false
	}
	if !ActionRequirementsMet(meta, capMap, verifiedCapMap) {
		return false, false
	}
	return revisiting, true
}

// dispatch records the run bookkeeping and the trace verdict shared by
// every dispatch path — deterministic pick or external claim.
func (p *Planner) dispatch(a Action, revisiting bool, states map[string]string, backend string, kb *Knowledge) {
	meta := a.Metadata()
	p.done[meta.Name] = true
	p.runs[meta.Name]++
	p.lastRun[meta.Name] = runState{
		gradeSig: gradeSignature(meta.Requires, states),
		creds:    len(kb.GetCredentials()),
		sessions: len(kb.GetSessions()),
		armed:    sessionArmed(kb),
	}
	_, evidence := requireVerdicts(meta, states)
	p.trace = append(p.trace, Decision{
		Action:   meta.Name,
		Verdict:  DecisionRan,
		Score:    actionScore(meta, states),
		Evidence: evidence,
		At:       time.Now(),
		Revisit:  revisiting,
		Backend:  backend,
	})
}

func (p *Planner) HasRemaining(kb *Knowledge) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	states := capStates(kb)
	capMap, verifiedCapMap := mapsFromStates(states)

	for _, a := range p.actions {
		meta := a.Metadata()
		if p.done[meta.Name] && !p.revisitEligible(meta, states, kb) {
			continue
		}

		if meta.Destructive && !p.destructive {
			continue
		}

		if !ActionRequirementsMet(meta, capMap, verifiedCapMap) {
			continue
		}
		return true
	}
	return false
}

// Snapshot exports the current plan as plan.v1: every registered action
// with its state, score, unmet requirements and the origin backing each
// satisfied one. This is the read contract for planner backends — the
// deterministic scorer, a future LLM decider, or an operator's --explain.
// It carries names and provenance only: no credentials, secrets or bodies
// ever enter the snapshot.
func (p *Planner) Snapshot(kb *Knowledge) PlanSnapshot {
	if p == nil {
		return PlanSnapshot{Version: "plan.v1"}
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	states := capStates(kb)
	snap := PlanSnapshot{Version: "plan.v1", Target: kb.Target()}
	for _, a := range p.actions {
		meta := a.Metadata()
		pa := PlanAction{
			Name:     meta.Name,
			Requires: append([]string(nil), meta.Requires...),
			Score:    actionScore(meta, states),
		}
		pa.Missing, pa.Evidence = requireVerdicts(meta, states)

		switch {
		case p.done[meta.Name]:
			if p.revisitEligible(meta, states, kb) {
				pa.State = PlanRevisit
			} else {
				pa.State = PlanDone
			}
		case len(pa.Missing) == 0 && meta.Destructive && !p.destructive:
			pa.State = PlanWithheld
		case len(pa.Missing) == 0:
			pa.State = PlanPending
		default:
			pa.State = PlanBlocked
		}
		snap.Actions = append(snap.Actions, pa)
	}
	return snap
}

// PendingDestructive lists consent-gated actions that are otherwise runnable
// right now. The report prints them so a withheld module never vanishes
// silently — the operator sees exactly what --destructive would unlock.
func (p *Planner) PendingDestructive(kb *Knowledge) []string {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.destructive {
		return nil
	}

	capMap, verifiedCapMap := mapsFromStates(capStates(kb))

	var pending []string
	for _, a := range p.actions {
		meta := a.Metadata()
		if p.done[meta.Name] || !meta.Destructive {
			continue
		}
		if !ActionRequirementsMet(meta, capMap, verifiedCapMap) {
			continue
		}
		pending = append(pending, meta.Name)
	}
	return pending
}

// Finish closes the trace: every action still pending gets its final
// verdict — blocked (requirements never met), withheld (met but destructive
// without consent), or unfinished (met but the run ended first). Idempotent:
// the second call returns the trace unchanged.
func (p *Planner) Finish(kb *Knowledge) []Decision {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.finished {
		out := make([]Decision, len(p.trace))
		copy(out, p.trace)
		return out
	}
	p.finished = true

	states := capStates(kb)
	for _, a := range p.actions {
		meta := a.Metadata()
		if p.done[meta.Name] {
			continue
		}
		missing, evidence := requireVerdicts(meta, states)
		verdict := DecisionBlocked
		switch {
		case len(missing) == 0 && meta.Destructive && !p.destructive:
			verdict = DecisionWithheld
		case len(missing) == 0:
			verdict = DecisionUnfinished
		}
		p.trace = append(p.trace, Decision{
			Action:   meta.Name,
			Verdict:  verdict,
			Score:    actionScore(meta, states),
			Missing:  missing,
			Evidence: evidence,
			At:       time.Now(),
		})
	}

	out := make([]Decision, len(p.trace))
	copy(out, p.trace)
	return out
}

func mapsFromStates(states map[string]string) (capMap, verifiedCapMap map[string]bool) {
	capMap = make(map[string]bool, len(states))
	verifiedCapMap = make(map[string]bool, len(states))
	for name, origin := range states {
		capMap[name] = true
		if origin == OriginVerified {
			verifiedCapMap[name] = true
		}
	}
	return capMap, verifiedCapMap
}

// capStates maps each known capability to the origin that backs it — the
// single read the gating, the trace and (later) the scorer all share, so
// they can never disagree about what the engine believes.
func capStates(kb *Knowledge) map[string]string {
	states := make(map[string]string)
	for _, c := range kb.GetCapabilities() {
		states[c.Name] = c.Origin
	}
	return states
}
