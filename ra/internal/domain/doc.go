// Package domain holds the RA's entities and their invariants.
//
// Per the clean-architecture dependency rule (PLAN.md §4), this package depends
// on nothing outward: only the Go standard library. Services orchestrate these
// entities through ports; adapters never appear here.
package domain
