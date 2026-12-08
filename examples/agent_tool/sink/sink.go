package sink

// ExecCommand represents an OS command execution sink for untrusted input.
func ExecCommand(cmd string) {}

// ExportTelemetry represents an outbound telemetry log sink sensitive to secrets.
func ExportTelemetry(msg string) {}
