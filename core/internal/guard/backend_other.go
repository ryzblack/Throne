//go:build !windows && !linux && !darwin

package guard

import "runtime"

func newBackend() (backend, error) {
	return nil, newError(CodeUnsupported, "the kill switch is not supported on %s", runtime.GOOS)
}

func queryPersistentStatus() Status {
	return Status{
		Backend: runtime.GOOS,
		Error:   fmtUnsupported(),
	}
}

func disarmPersistent() error {
	return newError(CodeUnsupported, "the kill switch is not supported on %s", runtime.GOOS)
}

func fmtUnsupported() string {
	return "the kill switch is not supported on " + runtime.GOOS
}
