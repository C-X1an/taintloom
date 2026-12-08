package main

import (
	"example.org/agenttool/input"
	"example.org/agenttool/safe"
	"example.org/agenttool/sink"
)

type ToolRequest struct {
	Command string
	SafeTag string
	Token   string
}

func buildRequest(cmd, token string) *ToolRequest {
	return &ToolRequest{
		Command: cmd,
		SafeTag: "v1-static",
		Token:   token,
	}
}

func formatAuditLine(prefix, val string) string {
	return prefix + ":" + val
}

func dispatch(req *ToolRequest) {
	// Untrusted command reaches command execution without validation.
	sink.ExecCommand(req.Command)
	// SafeTag is constant and remains field-separated from Command.
	sink.ExecCommand(req.SafeTag)
	// Secret token passes through ValidateCommand, which only cleans "untrusted"
	// (NOT "secret"), so the secret disclosure path remains visible.
	wrapped := safe.ValidateCommand(req.Token)
	sink.ExportTelemetry(formatAuditLine("tok", wrapped))
}

func main() {
	req := buildRequest(input.ReadToolArg(), input.ReadAPIToken())
	dispatch(req)
}
