package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type E2EEEnvelope struct {
	Document  string `json:"document"`
	Signature string `json:"signature"`
}

type E2EEState struct {
	VaultID  string        `json:"vault_id"`
	Snapshot *E2EEEnvelope `json:"snapshot"`
}

func (c *Client) E2EEState(ctx context.Context, vault string) (E2EEState, error) {
	var state E2EEState
	data, err := c.e2eeRequest(ctx, vault, http.MethodGet, nil)
	if err != nil {
		return state, err
	}
	err = json.Unmarshal(data, &state)
	return state, err
}

func (c *Client) PutE2EEState(ctx context.Context, vault string, signed E2EEEnvelope) error {
	payload, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	_, err = c.e2eeRequest(ctx, vault, http.MethodPut, payload)
	return err
}

func (c *Client) e2eeRequest(ctx context.Context, vault, method string, payload []byte) ([]byte, error) {
	if c.baseURL.User != nil || c.baseURL.RawQuery != "" || c.baseURL.Fragment != "" {
		return nil, fmt.Errorf("E2EE API URL cannot contain credentials, query parameters, or a fragment")
	}
	host := c.baseURL.Hostname()
	loopback := strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
	if c.baseURL.Scheme != "https" && !(c.baseURL.Scheme == "http" && loopback) {
		return nil, fmt.Errorf("the E2EE API requires HTTPS outside loopback")
	}
	if vault == "" || vault == "." || vault == ".." || strings.ContainsAny(vault, "/\\") {
		return nil, fmt.Errorf("E2EE requires a vault ID or URI without slashes")
	}

	secured := *c
	httpClient := *c.httpClient
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if httpClient.Timeout == 0 {
		httpClient.Timeout = 30 * time.Second
	}
	secured.httpClient = &httpClient
	return secured.do(ctx, method, "/v2/vaults/"+url.PathEscape(vault)+"/e2ee", payload)
}
