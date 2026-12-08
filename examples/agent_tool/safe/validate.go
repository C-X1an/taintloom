package safe

// ValidateCommand is an operator-reviewed wrapper modelled to clean untrusted
// command-injection taint ONLY; it does NOT sanitize secret disclosure.
func ValidateCommand(cmd string) string { return cmd }
