package db

import (
	"errors"
	"fmt"
	"net/netip"
)

const (
	ControlModeInternal = "internal"
	ControlModeExternal = "external"
)

var (
	ErrControlModeInvalid = errors.New("control_mode must be internal or external")
	ErrExternalScope      = errors.New("external control requires explicit scope with an enabled network allow rule or approved company egress")
	ErrExternalPosture    = errors.New("external control requires target_gate on and turbo off")
	ErrExternalLLM        = errors.New("external control does not use internal LLM profiles")
	ErrExternalSandbox    = errors.New("external control requires a ready sandbox in required mode")
)

// validateControl runs before opening the creation transaction. In particular,
// callers outside the HTTP handler cannot silently skip the sandbox preflight.
func (opts *TaskCreateOptions) validateControl() error {
	switch opts.ControlMode {
	case "", ControlModeInternal:
		opts.ControlMode = ControlModeInternal
		return nil
	case ControlModeExternal:
	default:
		return ErrControlModeInvalid
	}
	if opts.Turbo || (opts.TargetGate != nil && !*opts.TargetGate) {
		return ErrExternalPosture
	}
	if len(opts.LLMProfileIDs) != 0 || (opts.LLMRotate != nil && *opts.LLMRotate) {
		return ErrExternalLLM
	}
	// Only allow rules representable in the sandbox's network policy count.
	// Company IDs are checked against the frozen grants inside the transaction.
	hasScope := len(opts.CompanyIDs) > 0
	for _, rule := range opts.InterceptRules {
		if !rule.Enabled || rule.Action != "allow" {
			continue
		}
		switch rule.Kind {
		case "exact_domain":
			if _, err := ValidInterceptDomain(rule.Pattern); err != nil {
				return ErrExternalScope
			}
		case "domain_suffix":
			if _, err := ValidDomainSuffixPattern(rule.Pattern); err != nil {
				return ErrExternalScope
			}
		case "exact_ip":
			if _, ok := CanonicalInterceptIP(rule.Pattern); !ok {
				return ErrExternalScope
			}
		case "cidr":
			if p, err := netip.ParsePrefix(rule.Pattern); err != nil || p.Bits() == 0 {
				return ErrExternalScope
			}
		default:
			return ErrExternalScope
		}
		hasScope = true
	}
	if !hasScope {
		return ErrExternalScope
	}
	if opts.CheckExternalSandbox == nil {
		return ErrExternalSandbox
	}
	if err := opts.CheckExternalSandbox(); err != nil {
		return fmt.Errorf("%w: %w", ErrExternalSandbox, err)
	}
	return nil
}
