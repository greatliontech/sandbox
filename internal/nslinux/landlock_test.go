//go:build linux

package nslinux

import (
	"testing"
	"unsafe"
)

func TestLandlockRulesetAttrLayout(t *testing.T) {
	var attr landlockRulesetAttr
	if got := unsafe.Sizeof(attr); got != 24 {
		t.Fatalf("sizeof(landlockRulesetAttr) = %d, want 24", got)
	}
	if got := unsafe.Offsetof(attr.handledAccessFS); got != 0 {
		t.Fatalf("offsetof(handledAccessFS) = %d, want 0", got)
	}
	if got := unsafe.Sizeof(attr.handledAccessFS); got != 8 {
		t.Fatalf("sizeof(handledAccessFS) = %d, want 8", got)
	}
	if got := unsafe.Offsetof(attr.handledAccessNet); got != 8 {
		t.Fatalf("offsetof(handledAccessNet) = %d, want 8", got)
	}
	if got := unsafe.Sizeof(attr.handledAccessNet); got != 8 {
		t.Fatalf("sizeof(handledAccessNet) = %d, want 8", got)
	}
	if got := unsafe.Offsetof(attr.scoped); got != 16 {
		t.Fatalf("offsetof(scoped) = %d, want 16", got)
	}
	if got := unsafe.Sizeof(attr.scoped); got != 8 {
		t.Fatalf("sizeof(scoped) = %d, want 8", got)
	}
}
