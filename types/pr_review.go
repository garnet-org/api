package types

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/garnet-org/api/validator"
)

type PRReviewInput struct {
	GitHubOrg  string `json:"githubOrg" desc:"GitHub repository owner (organization or user)"`
	Repo       string `json:"repo" desc:"Bare GitHub repository name without its owner"`
	PullNumber *int   `json:"pullNumber,omitempty" desc:"Positive pull request number; omit when passing headSha"`
	HeadSHA    string `json:"headSha,omitempty" desc:"Full 40-character lowercase head SHA resolving to exactly one open PR; omit when passing pullNumber"`
}

func (in *PRReviewInput) Validate() error {
	v := validator.New()
	in.GitHubOrg = strings.TrimSpace(in.GitHubOrg)
	in.Repo = strings.TrimSpace(in.Repo)
	if !regexp.MustCompile(`^[A-Za-z0-9-]+$`).MatchString(in.GitHubOrg) {
		v.Add("githubOrg", "invalid github organization")
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_.-]+$`).MatchString(in.Repo) || in.Repo == "." || in.Repo == ".." {
		v.Add("repo", "invalid repository")
	}
	if (in.PullNumber != nil) == (in.HeadSHA != "") {
		v.Add("pullNumber", "exactly one of pullNumber or headSha is required")
	}
	if in.PullNumber != nil && *in.PullNumber <= 0 {
		v.Add("pullNumber", "must be positive")
	}
	if in.HeadSHA != "" && !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(in.HeadSHA) {
		v.Add("headSha", "invalid commit SHA")
	}
	return v.AsError()
}

type PRReview struct {
	Result         string              `json:"result" desc:"Classification copied from garnet:summary.outcome in the App comment"`
	CaptureQuality string              `json:"capture_quality" desc:"Declared capture quality; best-effort is limited to recorded observations"`
	Status         RuntimeReviewStatus `json:"status" desc:"Record usability: finalized, missing, malformed, stale, recording, incomplete, or unsupported"`
	Scope          string              `json:"scope"`
	HeadSHA        string              `json:"head_sha"`
	MarkerCommit   string              `json:"marker_commit"`
	BoundToHead    bool                `json:"bound_to_head"`
	Reasons        []string            `json:"reasons"`
	CommentURL     string              `json:"comment_url" desc:"Garnet App comment with the rendered record and job links"`
	Envelope       json.RawMessage     `json:"envelope,omitempty" desc:"Original garnet:summary marker; its outcome is mirrored in result"`
	ProfileIDs     []string            `json:"profile_ids,omitempty"`
}

type RuntimeReviewStatus string

const (
	RuntimeReviewStatusFinalized   RuntimeReviewStatus = "finalized"
	RuntimeReviewStatusMissing     RuntimeReviewStatus = "missing"
	RuntimeReviewStatusMalformed   RuntimeReviewStatus = "malformed"
	RuntimeReviewStatusStale       RuntimeReviewStatus = "stale"
	RuntimeReviewStatusRecording   RuntimeReviewStatus = "recording"
	RuntimeReviewStatusIncomplete  RuntimeReviewStatus = "incomplete"
	RuntimeReviewStatusUnsupported RuntimeReviewStatus = "unsupported"
)
