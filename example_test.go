//go:build linux || darwin || windows

package sandbox_test

import (
	"fmt"
	"log"

	"github.com/greatliontech/sandbox"
)

func ExampleNew() {
	sb, err := sandbox.New(sandbox.Spec{
		Exec:    "/bin/true",
		MinTier: sandbox.OS,
		Limits: sandbox.Limits{
			MemoryBytes: 64 << 20,
			CPUSeconds:  5,
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("tier before Start:", sb.Tier())
	// Output:
	// tier before Start: none
}

func ExampleNew_invalidSpec() {
	_, err := sandbox.New(sandbox.Spec{})
	fmt.Println(err)
	// Output:
	// sandbox: Spec.Exec is required
}

func ExampleIsolation_String() {
	for _, tier := range []sandbox.Isolation{
		sandbox.None,
		sandbox.Minimal,
		sandbox.OS,
		sandbox.Strong,
	} {
		fmt.Println(tier)
	}
	// Output:
	// none
	// minimal
	// os
	// strong
}
