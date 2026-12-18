// Package perm lists the permissions an API route can require.
//
// Operator sessions and task-scoped controller credentials are disjoint.
package perm

// Perm is the permission a route needs. The zero value means "not set", and
// a route without a permission is denied.
type Perm uint8

const (
	// Public routes are served without a session (sign-in, health, ready).
	Public Perm = iota + 1
	// Authenticated routes need a valid session.
	Authenticated
	// Controller routes must validate the lease in the broker transaction.
	Controller
)

func (p Perm) String() string {
	switch p {
	case Public:
		return "public"
	case Authenticated:
		return "authenticated"
	case Controller:
		return "controller"
	}
	return "none"
}
