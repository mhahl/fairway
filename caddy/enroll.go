package fairway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Credentials represents persisted node enrollment credentials in /data/fairway/credentials.json.
type Credentials struct {
	CentralURL string `json:"central_url"`
	NodeID     string `json:"node_id"`
	NodeName   string `json:"node_name"`
	APIKey     string `json:"api_key"`
}

type enrollRequest struct {
	EnrollToken   string   `json:"enroll_token"`
	NodeName      string   `json:"node_name"`
	CaddyVersion  string   `json:"caddy_version"`
	PluginVersion string   `json:"plugin_version"`
	Tags          []string `json:"tags,omitempty"`
}

type enrollResponse struct {
	NodeID string `json:"node_id"`
	APIKey string `json:"api_key"`
	Status string `json:"status"`
}

var errEnrollUnauthorized = errors.New("enrollment rejected by central server")

func credentialsPath(dataDir string) string {
	return filepath.Join(dataDir, "fairway", "credentials.json")
}

func loadMatchingCredentials(dataDir, centralURL, nodeName string) (*Credentials, bool) {
	raw, err := os.ReadFile(credentialsPath(dataDir))
	if err != nil {
		return nil, false
	}
	var creds Credentials
	if err := json.Unmarshal(raw, &creds); err != nil {
		return nil, false
	}
	if creds.CentralURL != centralURL || creds.NodeName != nodeName || creds.APIKey == "" {
		return nil, false
	}
	return &creds, true
}

func saveCredentialsAtomic(dataDir string, creds *Credentials) error {
	path := credentialsPath(dataDir)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "credentials-*.json.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func enrollOnce(ctx context.Context, client *http.Client, cfg Config, caddyVersion string) (*Credentials, string, error) {
	if cfg.EnrollToken == "" {
		return nil, "", fmt.Errorf("FAIRWAY_ENROLL_TOKEN is empty")
	}
	reqBody, err := json.Marshal(enrollRequest{
		EnrollToken:   cfg.EnrollToken,
		NodeName:      cfg.NodeName,
		CaddyVersion:  caddyVersion,
		PluginVersion: PluginVersion,
		Tags:          cfg.NodeTags,
	})
	if err != nil {
		return nil, "", err
	}

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, cfg.CentralURL+"/api/v1/nodes/enroll", bytes.NewReader(reqBody))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, "", fmt.Errorf("%w (status %d): %s", errEnrollUnauthorized, resp.StatusCode, string(body))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("enroll failed with HTTP %d: %s", resp.StatusCode, string(body))
	}

	var out enrollResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, "", fmt.Errorf("decode enroll response: %w", err)
	}
	if out.APIKey == "" {
		return nil, "", fmt.Errorf("enroll response missing api_key")
	}

	creds := &Credentials{
		CentralURL: cfg.CentralURL,
		NodeID:     out.NodeID,
		NodeName:   cfg.NodeName,
		APIKey:     out.APIKey,
	}
	return creds, out.Status, nil
}
