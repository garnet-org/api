package client

import (
	"context"
	"net/http"
	"net/url"

	"github.com/garnet-org/api/types"
)

func mcpClientsPath(projectID string) string {
	return "/api/v1/projects/" + url.PathEscape(projectID) + "/mcp-clients"
}

func (c *Client) MCPClients(ctx context.Context, projectID string) ([]types.MCPClient, error) {
	var clients []types.MCPClient
	err := c.do(ctx, &clients, http.MethodGet, mcpClientsPath(projectID), nil)

	return clients, err
}

func mcpGrantPath(projectID, clientID string) string {
	return mcpClientsPath(projectID) + "/" + url.PathEscape(clientID)
}

func (c *Client) GrantMCPAccess(ctx context.Context, projectID, clientID string) error {
	return c.do(ctx, nil, http.MethodPut, mcpGrantPath(projectID, clientID), nil)
}

func (c *Client) RevokeMCPAccess(ctx context.Context, projectID, clientID string) error {
	return c.do(ctx, nil, http.MethodDelete, mcpGrantPath(projectID, clientID), nil)
}
