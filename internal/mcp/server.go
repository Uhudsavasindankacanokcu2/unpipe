package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unpipe/internal/audit"
	"github.com/Uhudsavasindankacanokcu2/unpipe/internal/perms"
	"github.com/Uhudsavasindankacanokcu2/unpipe/internal/pin"
	"github.com/Uhudsavasindankacanokcu2/unpipe/internal/wf"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Serve runs a stdio JSON-RPC 2.0 MCP server exposing unpipe CI/CD security tools.
func Serve(defaultDir, version string, in io.Reader, out io.Writer) error {
	br := bufio.NewReader(in)
	bw := bufio.NewWriter(out)
	for {
		payload, framed, err := readMessage(br)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if len(strings.TrimSpace(string(payload))) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			continue
		}
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		resp := handle(defaultDir, version, req)
		if err := writeMessage(bw, resp, framed); err != nil {
			return err
		}
	}
}

func handle(defaultDir, version string, req rpcRequest) rpcResponse {
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		resp.Result = map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "unpipe", "version": version},
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{
			"tools": []map[string]any{
				{
					"name":        "unpipe_audit",
					"description": "Audit GitHub Actions workflows, .gitlab-ci.yml, and azure-pipelines.yml pipelines for exploit chains, script injection, and unpinned actions.",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"path": map[string]any{"type": "string"},
						},
					},
				},
				{
					"name":        "unpipe_perms",
					"description": "Generate minimal least-privilege permissions: blocks for GitHub Actions workflows.",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"path": map[string]any{"type": "string"},
						},
					},
				},
				{
					"name":        "unpipe_verify_lock",
					"description": "Verify workflow action SHAs offline against .unpipe.lock.",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"path":     map[string]any{"type": "string"},
							"lockfile": map[string]any{"type": "string"},
						},
					},
				},
			},
		}
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			resp.Error = &rpcError{Code: -32602, Message: err.Error()}
			return resp
		}
		text, err := callTool(defaultDir, p.Name, p.Arguments)
		if err != nil {
			resp.Error = &rpcError{Code: -32602, Message: err.Error()}
			return resp
		}
		resp.Result = map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
		}
	default:
		resp.Error = &rpcError{Code: -32601, Message: "method not found: " + req.Method}
	}
	return resp
}

func callTool(defaultDir, name string, args map[string]any) (string, error) {
	target, _ := args["path"].(string)
	if strings.TrimSpace(target) == "" {
		target = defaultDir
	}
	switch name {
	case "unpipe_audit":
		rep, err := audit.AuditPath(target, audit.Options{})
		if err != nil {
			return "", err
		}
		raw, _ := json.MarshalIndent(rep, "", "  ")
		return string(raw), nil
	case "unpipe_perms":
		files, err := audit.DiscoverWorkflows(target)
		if err != nil {
			return "", err
		}
		var b strings.Builder
		for _, f := range files {
			raw, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			w := wf.Parse(f, string(raw))
			b.WriteString(perms.RenderSuggestedPermissions(w))
			b.WriteByte('\n')
		}
		return b.String(), nil
	case "unpipe_verify_lock":
		lf, _ := args["lockfile"].(string)
		if strings.TrimSpace(lf) == "" {
			lf = ".unpipe.lock"
		}
		drifts, err := pin.VerifyLock(target, lf)
		if err != nil {
			return "", err
		}
		raw, _ := json.MarshalIndent(map[string]any{"drifts": drifts, "ok": len(drifts) == 0}, "", "  ")
		return string(raw), nil
	default:
		return "", fmt.Errorf("unknown tool: %s", name)
	}
}

func readMessage(r *bufio.Reader) ([]byte, bool, error) {
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, false, err
		}
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if strings.HasPrefix(trim, "{") {
			return []byte(trim), false, nil
		}
		if strings.HasPrefix(strings.ToLower(trim), "content-length:") {
			val := strings.TrimSpace(trim[len("content-length:"):])
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 || n > 16<<20 {
				return nil, true, fmt.Errorf("invalid Content-Length: %q", val)
			}
			for {
				hdr, err := r.ReadString('\n')
				if err != nil {
					return nil, true, err
				}
				if strings.TrimSpace(hdr) == "" {
					break
				}
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(r, buf); err != nil {
				return nil, true, err
			}
			return buf, true, nil
		}
	}
}

func writeMessage(w *bufio.Writer, resp rpcResponse, framed bool) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if framed {
		if _, err := fmt.Fprintf(w, "Content-Length: %d\r\n\r\n", len(data)); err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	} else {
		if _, err := w.Write(data); err != nil {
			return err
		}
		if err := w.WriteByte('\n'); err != nil {
			return err
		}
	}
	return w.Flush()
}
