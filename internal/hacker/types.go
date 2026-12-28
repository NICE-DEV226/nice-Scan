package hacker

import (
	"context"
	"time"

	"github.com/NICE-DEV226/nice-Scan/internal/transport"
	"github.com/NICE-DEV226/nice-Scan/internal/types"
)

// Severity aliases the engine severity so hacker findings and engine
// findings share one severity vocabulary — the engagement report and the
// scan sinks can compare them without a conversion table.
type Severity = types.Severity

const (
	SevInfo     = types.SeverityInfo
	SevLow      = types.SeverityLow
	SevMedium   = types.SeverityMedium
	SevHigh     = types.SeverityHigh
	SevCritical = types.SeverityCritical
)

// Capability origin values. Three provenance tiers:
//
//   - verified: the scanner EXECUTED an interaction and observed an effect
//     attributable to its own probe (a login that answered differently
//     with and without the credential, a canary that came back classified,
//     a traversal that returned file content). The planner unlocks
//     sensitive actions and the chainer builds attack chains only from
//     these.
//   - observed: the scanner fetched data directly from the target over the
//     wire, and the capability rests on shape or keywords read inside
//     remote-controlled content (a form whose markup says "upload", a
//     page whose body contains "/api"). Real observation, unproven
//     capability: it cannot unlock sensitive actions and it must not be
//     the only basis of a critical report headline.
//   - hint: derived by substring matching over remote-controlled text
//     (finding descriptions, third-party feeds). Unproven; may guide
//     read-only probing of the same target only.
const (
	OriginVerified = "verified"
	OriginObserved = "observed"
	OriginHint     = "hint"
)

type Capability struct {
	Name string
	// Origin records how this capability was established. The planner, chainer
	// and risk scoring treat anything below verified as unproven. Leaving
	// Origin empty is refused by design: AddCapability records a silent
	// empty origin as observed (the lowest tier a direct fetch can support),
	// so a sloppy call can never fabricate verified evidence.
	Origin  string
	Target  string
	Details map[string]string
}

// Finding aliases the engine finding so engagement results flow through
// the same sinks (terminal, JSON, SARIF, HTML reports) as scan findings.
// Details was renamed Metadata to match; Confidence/Prov stay unset —
// the hacker pipeline reports evidence text, not engine-grade proofs.
type Finding = types.Finding

type Credential struct {
	Username string
	Password string
	Source   string
	Valid    bool
}

type Page struct {
	URL     string
	Title   string
	Forms   int
	Links   []string
	JSFiles []string
	BodyLen int
	Status  int
}

type Endpoint struct {
	Path        string
	Method      string
	Status      int
	BodyLen     int
	ContentType string
}

type SessionToken struct {
	Token  string
	Type   string
	Source string
	Valid  bool
}

type ChainStep struct {
	Action    string
	Input     string
	Output    string
	Success   bool
	Impact    string
	Timestamp time.Time
}

type AttackChain struct {
	Name      string
	Steps     []ChainStep
	Impact    string
	RiskScore float64
	Target    string
}

type ActionMetadata struct {
	Name        string
	Description string
	Priority    int
	Requires    []string
	Provides    []string
	// Sensitive marks actions that attack with credentials or modify target
	// state (credential brute force, file upload, session takeover). A
	// sensitive action only runs when every Requires capability is verified
	// (Origin == OriginVerified), never from remote-text hints.
	Sensitive bool
	// Destructive marks actions that write to the target (shell upload,
	// mutation fuzzing, credential spray) or bulk-extract production data
	// (SQLi dumps, LFI file reads, S3 downloads). The planner refuses to
	// dispatch them unless the operator granted --destructive consent at
	// run time — registration is not consent, and neither is a chain
	// spawning them.
	Destructive bool
	// Revisitable marks a read-only action that accepts ONE second pass
	// when the evidence under its feet changed: a require's origin grade
	// upgraded (hint → observed → verified) or a credential/session was
	// captured since its first run. This is the planner's backpropagation
	// — new proof reopens a branch instead of freezing the first verdict.
	// Destructive actions are never revisitable: consent covers one pass.
	Revisitable bool
}

type ActionResult struct {
	Findings []Finding
	Actions  []Action
}

type Action interface {
	Metadata() ActionMetadata
	Execute(ctx context.Context, target string, kb *Knowledge, client *transport.Client) ActionResult
}

type JWTToken struct {
	Raw       string
	Header    map[string]any
	Payload   map[string]any
	Algorithm string
	Valid     bool
	Role      string
	Subject   string
}

// DecisionVerdict records what became of an action during a run. The trace
// is the planner's answer to "why did/didn't X run" — a consumer (report,
// model, operator) can rank decisions instead of trusting a step count.
type DecisionVerdict string

const (
	// DecisionRan: the action was dispatched and executed.
	DecisionRan DecisionVerdict = "ran"
	// DecisionBlocked: the run ended with the action still pending because
	// its requirements were never met — final state, not a momentary skip.
	DecisionBlocked DecisionVerdict = "blocked"
	// DecisionWithheld: requirements were met but the action is destructive
	// and the operator never consented.
	DecisionWithheld DecisionVerdict = "withheld"
	// DecisionUnfinished: requirements were met but the run ended (timeout,
	// interrupt) before dispatch.
	DecisionUnfinished DecisionVerdict = "unfinished"
	// DecisionSpawned: registered mid-run by another action's result.
	DecisionSpawned DecisionVerdict = "spawned"
)

// Decision is one planner verdict. Evidence maps each satisfied Requires
// capability to the origin that backs it, so a reader sees not just THAT an
// action ran but on whose word (verified evidence vs remote-text hint).
type Decision struct {
	Action  string
	Verdict DecisionVerdict
	// Score is the evidence-weighted ranking the planner assigned (0–1):
	// the weakest origin among the action's satisfied requires. Recorded
	// so a consumer can audit WHY this action went before another.
	Score    float64
	Missing  []string
	Evidence map[string]string
	At       time.Time
	// Revisit marks a second dispatch of a Revisitable action after its
	// evidence base changed — the trace distinguishes "ran again" from
	// "ran once".
	Revisit bool
	// Backend names who picked the dispatch: "planner" for the
	// deterministic scorer, "chooser" when an external decider named the
	// action. Empty on non-dispatch verdicts (blocked/withheld/unfinished).
	Backend string `json:"backend,omitempty"`
}

// PlanState is where an action stands in the planner's current view.
type PlanState string

const (
	PlanPending  PlanState = "pending"         // runnable right now
	PlanDone     PlanState = "done"            // dispatched, not revisit-eligible
	PlanRevisit  PlanState = "revisit-pending" // ran once, evidence moved — eligible for its single second pass
	PlanBlocked  PlanState = "blocked"         // requirements unmet
	PlanWithheld PlanState = "withheld"        // runnable but destructive without consent
)

// PlanAction is one row of the plan snapshot: what the action needs, what
// backs those needs, and where it stands. This is the contract a planner
// backend (deterministic or LLM) reads — names and origins only, never
// secrets or bodies.
type PlanAction struct {
	Name     string
	State    PlanState
	Score    float64
	Requires []string
	Missing  []string
	Evidence map[string]string
}

// PlanSnapshot is the versioned export of planner state ("plan.v1").
type PlanSnapshot struct {
	Version string
	Target  string
	Actions []PlanAction
}

// ActionMetric is the per-action cost of a run: wall time and findings
// produced. Paired with Decisions it separates "ran and found nothing"
// (cheap, fine) from "ran and cost the budget" (worth revisiting).
type ActionMetric struct {
	Action   string
	Duration time.Duration
	Findings int
}

// Coverage is the honest ledger of what the run actually probed — counts
// per surface class, derived from executed requests only. It answers the
// question every scanner report dodges: "what was NOT tested?" A consumer
// can diff discovered surface (endpoints, pages) against probed surface
// and see the gaps instead of trusting a step count.
type Coverage struct {
	Pages     int // distinct pages the crawler fetched
	Endpoints int // distinct endpoints recorded in the knowledge base
	JSFiles   int // script URLs queued for analysis
	Paths     int // fuzz paths that received a response
	Params    int // parameter probes that received a response
	Checked   int // URLs the dedup ledger refused to re-probe
}

type Report struct {
	Target       string
	Duration     time.Duration
	Steps        int
	Impact       string
	RiskScore    float64
	AttackChains []AttackChain
	Findings     []Finding
	Capabilities []Capability
	Credentials  []Credential
	Endpoints    []Endpoint
	Pages        []Page
	// PendingDestructive names runnable actions withheld for lack of
	// --destructive consent, so the report never silently omits a module.
	PendingDestructive []string
	// Decisions is the planner's full verdict trail: what ran, what was
	// blocked and on which missing capability, what was withheld, what a
	// peer action spawned. Nil on a brain that never ran.
	Decisions []Decision
	// Metrics records per-action cost for every executed step, in order.
	Metrics []ActionMetric
	// Coverage summarizes the probed surface at report time.
	Coverage Coverage
	// Explanation is the human-readable synthesis of the run: what the
	// planner did, what evidence it waited on, what it covered. Derived
	// from Decisions+Coverage — never hand-written, so it cannot drift
	// from the trace it summarizes.
	Explanation []string
}
