// Copyright © 2026 OpenCHAMI a Series of LF Projects, LLC
//
// SPDX-License-Identifier: MIT

package tokenservice

import "errors"

// bootstrapCredentialDenial requires every joined cause to be a credential denial.
// A matching sentinel alongside a storage error must not penalize the caller.
func bootstrapCredentialDenial(err error) bool {
	switch cause := err.(type) {
	case interface{ Unwrap() []error }:
		causes := cause.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, nested := range causes {
			if !bootstrapCredentialDenial(nested) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return bootstrapCredentialDenial(cause.Unwrap())
	default:
		return errors.Is(err, ErrBootstrapTokenNotFound) || errors.Is(err, ErrBootstrapTokenConsumed) || errors.Is(err, ErrBootstrapTokenExpired)
	}
}
