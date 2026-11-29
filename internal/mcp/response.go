package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// Response is the canonical, validated view used by response policy and task
// affinity. Application data inside content, structuredContent and error.data
// remains opaque; protocol object keys are checked only at known boundaries.
type Response struct {
	ResultType string
	TaskID     string
}

func protocolObject(body []byte, reserved ...string) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, err
	}
	if err := checkProtocolKeys(body, reserved...); err != nil {
		return nil, err
	}
	return fields, nil
}

func responseString(fields map[string]json.RawMessage, key string) (string, error) {
	raw, ok := fields[key]
	if !ok {
		return "", nil
	}
	var value string
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", fmt.Errorf("%s must be string", key)
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", fmt.Errorf("%s: %w", key, err)
	}
	return value, nil
}

// ParseResponse rejects ambiguous envelope/result fields before any consumer
// can classify, learn from, mutate or forward the original bytes. It accepts
// legacy results and extensions without imposing a resultType enum.
func ParseResponse(body []byte) (*Response, error) {
	fields, err := protocolObject(body, "jsonrpc", "id", "method", "params", "result", "error")
	if err != nil {
		return nil, err
	}
	version, err := responseString(fields, "jsonrpc")
	if err != nil || version != "2.0" {
		return nil, errors.New("jsonrpc version != 2.0")
	}
	if _, ok := fields["method"]; ok {
		return nil, errors.New("response contains method")
	}
	if _, ok := fields["params"]; ok {
		return nil, errors.New("response contains params")
	}
	result, hasResult := fields["result"]
	failure, hasError := fields["error"]
	if hasResult == hasError {
		return nil, errors.New("response requires exactly one of result or error")
	}
	resp := &Response{}
	if hasError {
		if _, err := protocolObject(failure, "code", "message", "data"); err != nil {
			return nil, fmt.Errorf("error: %w", err)
		}
		return resp, nil
	}
	// JSON-RPC permits non-object results. They carry no MCP classification.
	if trimmed := bytes.TrimSpace(result); len(trimmed) == 0 || trimmed[0] != '{' {
		return resp, nil
	}
	values, err := protocolObject(result, "resultType", "taskId", "content", "structuredContent", "isError", "inputRequests", "_meta", "tools", "ttlMs", "cacheScope")
	if err != nil {
		return nil, fmt.Errorf("result: %w", err)
	}
	resp.ResultType, err = responseString(values, "resultType")
	if err != nil {
		return nil, err
	}
	taskID, err := responseString(values, "taskId")
	if err != nil {
		return nil, err
	}
	if resp.ResultType == "task" {
		resp.TaskID = taskID
	}
	if raw, ok := values["content"]; ok {
		var blocks []json.RawMessage
		if err := json.Unmarshal(raw, &blocks); err != nil {
			return nil, fmt.Errorf("content: %w", err)
		}
		for _, block := range blocks {
			blockFields, err := protocolObject(block, "type", "mimeType", "text", "data", "resource", "uri", "annotations", "_meta")
			if err != nil {
				return nil, fmt.Errorf("content block: %w", err)
			}
			if resRaw, ok := blockFields["resource"]; ok {
				if trimmed := bytes.TrimSpace(resRaw); len(trimmed) > 0 && trimmed[0] == '{' {
					if _, err := protocolObject(resRaw, "uri", "mimeType", "text", "blob", "_meta"); err != nil {
						return nil, fmt.Errorf("content block resource: %w", err)
					}
				}
			}
		}
	}
	return resp, nil
}
