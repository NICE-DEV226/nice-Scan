package hacker

import (
	"sort"
	"sync"
	"time"
)

type Planner struct {
	mu          sync.Mutex
	actions     []Action
	done        map[string]bool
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

func (p *Planner) NextAction(kb *Knowledge) Action {
	p.mu.Lock()
	defer p.mu.Unlock()

	capMap, verifiedCapMap := p.capMaps(kb)
	states := capStates(kb)

	for _, a := range p.actions {
		name := a.Metadata().Name
		if p.done[name] {
			continue
		}

		if a.Metadata().Destructive && !p.destructive {
			continue
		}

		if !ActionRequirementsMet(a.Metadata(), capMap, verifiedCapMap) {
			continue
		}

		p.done[name] = true
		_, evidence := requireVerdicts(a.Metadata(), states)
		p.trace = append(p.trace, Decision{
			Action:   name,
			Verdict:  DecisionRan,
			Evidence: evidence,
			At:       time.Now(),
		})
		return a
	}
	return nil
}

func (p *Planner) HasRemaining(kb *Knowledge) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	capMap, verifiedCapMap := p.capMaps(kb)

	for _, a := range p.actions {
		name := a.Metadata().Name
		if p.done[name] {
			continue
		}

		if a.Metadata().Destructive && !p.destructive {
			continue
		}

		if !ActionRequirementsMet(a.Metadata(), capMap, verifiedCapMap) {
			continue
		}
		return true
	}
	return false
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

	capMap, verifiedCapMap := p.capMaps(kb)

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
			Missing:  missing,
			Evidence: evidence,
			At:       time.Now(),
		})
	}

	out := make([]Decision, len(p.trace))
	copy(out, p.trace)
	return out
}

func (p *Planner) capMaps(kb *Knowledge) (capMap, verifiedCapMap map[string]bool) {
	capMap = make(map[string]bool)
	verifiedCapMap = make(map[string]bool)
	for name, origin := range capStates(kb) {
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
