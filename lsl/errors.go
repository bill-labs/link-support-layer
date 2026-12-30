// SPDX-License-Identifier: LGPL-3.0-or-later

package lsl

import "fmt"

// DeclarationError is returned when the model refuses a declaration. It carries
// the clause that refused it, because "invalid VLAN" tells a caller what
// happened and `LNK-CAR-006` tells them why the model is entitled to say so --
// and because a refusal whose reason is only in prose is a refusal that drifts
// away from the document it came from.
type DeclarationError struct {
	Clause string
	Msg    string
}

func (e *DeclarationError) Error() string { return e.Clause + ": " + e.Msg }

func refuse(clause, format string, a ...any) error {
	return &DeclarationError{Clause: clause, Msg: fmt.Sprintf(format, a...)}
}
