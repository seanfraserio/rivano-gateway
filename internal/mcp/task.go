package mcp

import "encoding/json"

// TaskID returns the task handle from a Tasks-extension CreateTaskResult
// (SEP-2663): a response whose result carries resultType:"task" and a taskId.
// Returns "" for every other shape — complete results, errors, legacy
// results, and bodies that fail to parse. The resultType gate matters: a
// taskId on a non-task result is not a task creation and must not create
// routing affinity.
func TaskID(body []byte) string {
	resp, err := ParseResponse(body)
	if err != nil {
		return ""
	}
	return resp.TaskID
}

// ParamsTaskID returns params.taskId from a tasks/get, tasks/update, or
// tasks/cancel request, or "" when absent or unparseable.
func ParamsTaskID(params json.RawMessage) string {
	if len(params) == 0 {
		return ""
	}
	p, err := protocolObject(params, "taskId")
	if err != nil {
		return ""
	}
	id, _ := responseString(p, "taskId")
	return id
}
