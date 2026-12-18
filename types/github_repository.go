package types

import (
	"strings"
	"time"

	"github.com/garnet-org/api/validator"
)

type GitHubRepositoryVisibility string

const (
	GitHubRepositoryVisibilityPublic   GitHubRepositoryVisibility = "public"
	GitHubRepositoryVisibilityPrivate  GitHubRepositoryVisibility = "private"
	GitHubRepositoryVisibilityInternal GitHubRepositoryVisibility = "internal"
)

func (v GitHubRepositoryVisibility) IsValid() bool {
	return v == GitHubRepositoryVisibilityPublic || v == GitHubRepositoryVisibilityPrivate || v == GitHubRepositoryVisibilityInternal
}

type GitHubVisibilityObservation struct {
	RepositoryID int64                      `json:"repositoryID"`
	Visibility   GitHubRepositoryVisibility `json:"visibility"`
	ObservedAt   time.Time                  `json:"observedAt"`
}

func (o GitHubVisibilityObservation) IsValid() bool {
	return o.RepositoryID > 0 && o.Visibility.IsValid() && !o.ObservedAt.IsZero()
}

const (
	GitHubRepositoryVisibilitySourceOIDC        = "oidc"
	GitHubRepositoryVisibilitySourceAPI         = "api"
	GitHubRepositoryVisibilitySourceWebhook     = "webhook"
	GitHubRepositoryVisibilitySourceWorkflowRun = "workflow_run"
)

type GitHubRepository struct {
	RepositoryID      int64                      `json:"repositoryID" db:"repository_id"`
	OwnerID           int64                      `json:"ownerID" db:"owner_id"`
	OwnerLogin        string                     `json:"ownerLogin" db:"owner_login"`
	Name              string                     `json:"name" db:"name"`
	Visibility        GitHubRepositoryVisibility `json:"visibility" db:"visibility"`
	VisibilitySource  string                     `json:"visibilitySource" db:"visibility_source"`
	VisibilityUpdated *time.Time                 `json:"visibilityUpdatedAt,omitempty" db:"visibility_updated_at"`
	CreatedAt         time.Time                  `json:"createdAt" db:"created_at"`
	UpdatedAt         time.Time                  `json:"updatedAt" db:"updated_at"`
}

type UpsertGitHubRepository struct {
	RepositoryID     int64
	OwnerID          int64
	OwnerLogin       string
	Name             string
	Visibility       GitHubRepositoryVisibility
	VisibilitySource string
	// InstallationID links the repository to a GitHub App installation.
	// A nil value leaves any existing link untouched.
	InstallationID *int64
}

func (in UpsertGitHubRepository) Validate() error {
	v := validator.New()

	if in.RepositoryID <= 0 {
		v.Add("repositoryID", "repositoryID must be greater than 0")
	}
	if in.OwnerID <= 0 {
		v.Add("ownerID", "ownerID must be greater than 0")
	}
	if strings.TrimSpace(in.OwnerLogin) == "" {
		v.Add("ownerLogin", "ownerLogin is required")
	}
	if strings.TrimSpace(in.Name) == "" {
		v.Add("name", "name is required")
	}
	if !in.Visibility.IsValid() {
		v.Add("visibility", "visibility must be one of public, private, internal")
	}
	if in.InstallationID != nil && *in.InstallationID <= 0 {
		v.Add("installationID", "installationID must be greater than 0 when set")
	}

	return v.AsError()
}
