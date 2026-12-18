package types

import "time"

type MCPClient struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Granted   bool       `json:"granted"`
	GrantedAt *time.Time `json:"grantedAt,omitempty"`
}
