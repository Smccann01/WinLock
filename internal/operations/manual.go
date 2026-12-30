package operations

import "time"

// ResponseReview describes the controller's current plan. The application,
// scope and peer come exclusively from the installed controller.
type ResponseReview struct {
	Ticket, Machine, Scope, Application, Digest, Endpoint, Address, Recovery, Impact, Operator, Decision string
	PID                                                                                                  uint32
	Sequence                                                                                             int64
	Started, Observed, Expires                                                                           time.Time
	Limit                                                                                                int
}
