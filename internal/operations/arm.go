package operations

import "time"

// ArmReview describes a pre-authorized lab policy. It grants no authority.
type ArmReview struct {
	Ticket, Fingerprint, Operator, Machine, Application, Digest, Endpoint, Recovery string
	Limit                                                                           int
	PolicyExpires, ReviewExpires                                                    time.Time
}
