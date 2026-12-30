package main

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"winlock/internal/inbox"
	"winlock/internal/operations"
)

type responseTicket struct {
	review   operations.ResponseReview
	incident string
	revision int
	plan     string
}

func (t *responseTicket) take(key, reason string, now time.Time) (responseTicket, error) {
	saved := *t
	*t = responseTicket{}
	if key == "" || key != saved.review.Ticket || !now.Before(saved.review.Expires) || now.Before(saved.review.Observed) {
		return responseTicket{}, errors.New("response preview missing or expired. Review again")
	}
	if !validReason(reason) {
		return responseTicket{}, errors.New("enter a printable response reason of 5–256 bytes")
	}
	return saved, nil
}

func (t responseTicket) match(b inbox.Board) error {
	if t.incident == "" || t.revision < 1 || b.Gap != "" || b.Cursor != t.review.Sequence {
		return errors.New("incident coverage is incomplete or behind the live sample")
	}
	for _, r := range b.Items {
		if r.ID != t.incident {
			continue
		}
		if r.Revision != t.revision || r.Rule != "FIM-01" || r.Partial || len(r.Timeline) == 0 || (r.Status != "Open" && r.Status != "Acknowledged") {
			return errors.New("incident changed, resolved or incomplete. Reload incidents")
		}
		last := r.Timeline[len(r.Timeline)-1]
		if last.Partial || last.Sequence < 1 || last.Sequence > b.Cursor || !last.At.Equal(r.Last) || last.At.After(t.review.Observed) || r.Target != t.review.Application || len(last.After) != 64 || last.After != t.review.Digest {
			return errors.New("the latest file path and SHA-256 must match the eligible network owner")
		}
		return nil
	}
	return errors.New("incident no longer available")
}
func (t responseTicket) prompt(reason string) string {
	r := t.review
	impact := "Every instance at the selected executable path"
	if r.Scope == "Shield" {
		impact = "ALL applications"
	}
	source := "Manual Live Defense"
	if t.incident != "" {
		source = fmt.Sprintf("File incident %s · revision %d", t.incident, t.revision)
	}
	return fmt.Sprintf("%s · %s on %s\n%s\nPID %d · SHA-256 %s\n%s · new outbound TCP to %s on ALL ports\nObserved endpoint %s · samples %d and %d\n%s\nLimit %d seconds · recovery %s\nApproval expires %s\nReason · %s\n\nExisting connections may continue. Apply this temporary restriction?", source, r.Scope, r.Machine, r.Application, r.PID, r.Digest, impact, r.Address, r.Endpoint, r.Sequence-1, r.Sequence, r.Impact, r.Limit, r.Recovery, r.Expires.UTC().Format(time.RFC3339), reason)
}

func validReason(reason string) bool {
	return len(strings.TrimSpace(reason)) >= 5 && len(reason) <= 256 && strings.IndexFunc(reason, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}
func takeArm(p *operations.ArmReview, key, reason string, now time.Time) (operations.ArmReview, error) {
	saved := *p
	*p = operations.ArmReview{}
	if saved.Ticket == "" || key != saved.Ticket || !validReason(reason) || !now.Before(saved.ReviewExpires) || saved.ReviewExpires.Sub(now) > 2*time.Minute || saved.PolicyExpires.Sub(now) < 10*time.Minute {
		return operations.ArmReview{}, errors.New("invalid reason or stale one-shot review. Review again")
	}
	return saved, nil
}
