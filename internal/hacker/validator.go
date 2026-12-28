package hacker

import (
	"context"
	"net/url"
	"regexp"
	"strings"

	"github.com/NICE-DEV226/nice-Scan/internal/transport"
	"github.com/NICE-DEV226/nice-Scan/internal/types"
)

// Independent revalidation pass.
//
// The detector claims, the validator replays: each registered finding
// type gets its recorded probe issued ONE more time after the run, and
// the verdict is re-derived from the fresh response — never trusted from
// the stored text. A finding whose evidence no longer reproduces has its
// Confidence downgraded and Metadata["revalidation"] set, so consumers
// see "claimed once, failed replay" instead of a stale proof. Types with
// no mechanical oracle are simply not registered: absence from the
// registry means "not replayable", never "invalid".
//
// Every replay is a GET through the same scoped transport client — the
// pass adds zero new authority: it can only re-ask questions the scan
// already asked, inside the same scope, with the same consent level.

type findingValidator func(ctx context.Context, client *transport.Client, f Finding) (reproduced bool, detail string)

var findingValidators = map[string]findingValidator{
	"sqli_boolean":  validateSQLiBoolean,
	"xss_confirmed": validateXSSConfirmed,
	"open_redirect": validateOpenRedirect,
	"lfi_confirmed": validateLFIRecord,
	"lfi_file_read": validateLFIRecord,
}

var (
	rxSqliStateURL = regexp.MustCompile(`(?m)^(TRUE|FALSE): (\S+) →`)
	rxXSSProbeURL  = regexp.MustCompile(`(?m)^URL: (\S+)`)
	rxCanaryToken  = regexp.MustCompile(`nsx[0-9a-z]+`)
	rxRedirectEv   = regexp.MustCompile(`^(https?://\S+) → \d+ Location: (\S+)`)
	rxLFIRecord    = regexp.MustCompile(`^(.*?) @ (https?://\S+)\s*$`)
)

func replayGet(ctx context.Context, client *transport.Client, rawURL string, noRedirect bool) *types.Response {
	resp, err := client.Do(ctx, &types.Request{
		Method:     "GET",
		URL:        rawURL,
		NoRedirect: noRedirect,
	})
	if err != nil {
		return nil
	}
	return resp
}

// validateSQLiBoolean replays the TRUE and FALSE payload URLs recorded
// in Evidence and requires the size differential to still hold — the
// same oracle the detector used, asked again cold.
func validateSQLiBoolean(ctx context.Context, client *transport.Client, f Finding) (bool, string) {
	var tURL, fURL string
	for _, m := range rxSqliStateURL.FindAllStringSubmatch(f.Evidence, -1) {
		switch m[1] {
		case "TRUE":
			tURL = m[2]
		case "FALSE":
			fURL = m[2]
		}
	}
	if tURL == "" || fURL == "" {
		return false, "evidence lacks TRUE/FALSE probe URLs"
	}
	rT := replayGet(ctx, client, tURL, false)
	rF := replayGet(ctx, client, fURL, false)
	if rT == nil || rF == nil {
		return false, "probe replay failed"
	}
	if !sizeDiffers(len(rT.Body), len(rF.Body), 0.10) {
		return false, "TRUE/FALSE differential did not reproduce"
	}
	return true, "boolean differential reproduced"
}

// validateXSSConfirmed replays the recorded PoC URL and requires the
// scan's canary token to still reflect in the body.
func validateXSSConfirmed(ctx context.Context, client *transport.Client, f Finding) (bool, string) {
	m := rxXSSProbeURL.FindStringSubmatch(f.Evidence)
	if m == nil {
		return false, "evidence lacks probe URL"
	}
	canary := rxCanaryToken.FindString(m[1])
	if canary == "" {
		return false, "no canary token in probe URL"
	}
	resp := replayGet(ctx, client, m[1], false)
	if resp == nil {
		return false, "probe replay failed"
	}
	if !strings.Contains(string(resp.Body), canary) {
		return false, "canary no longer reflects"
	}
	return true, "canary still reflects"
}

// validateOpenRedirect replays the recorded probe URL without following
// redirects and requires a 3xx whose Location lands on the SAME host the
// original finding recorded — the redirect target is the claim, so the
// claim is what gets re-checked.
func validateOpenRedirect(ctx context.Context, client *transport.Client, f Finding) (bool, string) {
	m := rxRedirectEv.FindStringSubmatch(f.Evidence)
	if m == nil {
		return false, "evidence lacks probe URL or Location"
	}
	want, err := url.Parse(m[2])
	if err != nil || want.Host == "" {
		return false, "recorded Location is not a URL"
	}
	resp := replayGet(ctx, client, m[1], true)
	if resp == nil {
		return false, "probe replay failed"
	}
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return false, "no longer redirects"
	}
	loc := resp.Headers.Get("Location")
	got, err := url.Parse(loc)
	if err != nil || got.Host != want.Host {
		return false, "Location host changed"
	}
	return true, "redirect still lands on recorded host"
}

// validateLFIRecord replays the recorded file-read URL and requires the
// structural record that proved the read to still be present.
func validateLFIRecord(ctx context.Context, client *transport.Client, f Finding) (bool, string) {
	m := rxLFIRecord.FindStringSubmatch(f.Evidence)
	if m == nil {
		return false, "evidence lacks record/URL pair"
	}
	hit, testURL := strings.TrimSpace(m[1]), m[2]
	if hit == "" {
		return false, "empty record marker"
	}
	resp := replayGet(ctx, client, testURL, false)
	if resp == nil {
		return false, "probe replay failed"
	}
	if !strings.Contains(string(resp.Body), hit) {
		return false, "structural record no longer present"
	}
	return true, "file record still reads"
}

// validateFindings runs the revalidation pass over the knowledge base.
// Cancelled contexts skip entirely: an interrupted run has no business
// declaring its findings unproven because the operator stopped it.
func (b *Brain) validateFindings(ctx context.Context) {
	if b.client == nil || ctx.Err() != nil {
		return
	}
	for _, f := range b.kb.GetFindings() {
		if ctx.Err() != nil {
			return
		}
		v, ok := findingValidators[string(f.Type)]
		if !ok {
			continue
		}
		reproduced, detail := v(ctx, b.client, f)
		b.kb.UpdateFinding(amendForValidation(f, reproduced, detail))
	}
}

// amendForValidation folds the replay verdict into the finding. A
// reproduced claim is annotated, not promoted — replay confirms, it does
// not add proof methods. A failed replay halves the confidence and marks
// the reason, so the report shows a stale proof as stale.
func amendForValidation(f Finding, reproduced bool, detail string) Finding {
	if f.Metadata == nil {
		f.Metadata = map[string]string{}
	}
	if reproduced {
		f.Metadata["revalidation"] = "reproduced"
		return f
	}
	f.Metadata["revalidation"] = "not-reproduced"
	f.Metadata["revalidation_detail"] = types.Sanitize(detail)
	if f.Confidence > 0 {
		f.Confidence *= 0.4
	} else {
		f.Confidence = 0.2
	}
	return f
}
