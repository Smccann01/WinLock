package operations

// PolicyDraft accepts no paths or authorization flags from the renderer.
type PolicyDraft struct {
	Revision, Scope, Destination, Recovery, Reason string
	Protected                                      []string
	Minutes, MaxSeconds                            int
}

type PolicyEdit struct {
	Draft                      PolicyDraft
	Application, SHA256, Token string
	Reviewed                   int64
}
