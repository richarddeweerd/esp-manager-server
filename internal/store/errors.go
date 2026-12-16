package store

import (
	"errors"
	"fmt"
)

// The store's changes fail in three ways a caller handles, besides failures of the server:
//   - *BadInput: a value a person gave can't be used (an HTTP 400);
//   - *Refused: the change conflicts with the data as it is (an HTTP 409);
//   - ErrNotFound: what the change is about doesn't exist (an HTTP 404).
// The messages of the first two are in the words of the person who asked for the change.
// Publishing has its own, *Conflict, with a code for the upload API.

// ErrNotFound is returned when a product, group, channel, release, key or image doesn't exist.
var ErrNotFound = errors.New("not found")

// BadInput is a value a person gave that can't be used; its message says why, in their words.
type BadInput struct{ msg string }

func (e *BadInput) Error() string { return e.msg }

func badInput(format string, args ...any) error { return &BadInput{msg: fmt.Sprintf(format, args...)} }

// Refused is a change the data doesn't allow as it is; its message says why, in the words of
// the person who asked.
type Refused struct{ msg string }

func (e *Refused) Error() string { return e.msg }

var (
	// ErrProductExists is returned for a product name already in use.
	ErrProductExists error = &Refused{"There's a product with that name already."}
	// ErrGroupExists is returned for a group name already in use, whatever its case.
	ErrGroupExists error = &Refused{"There's a group with that name already."}
	// ErrGroupNotEmpty is returned when deleting a group that still has products.
	ErrGroupNotEmpty error = &Refused{"Only an empty group can be deleted: move its products to another group, or to none, first."}
)
