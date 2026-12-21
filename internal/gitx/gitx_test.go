package gitx

import (
	"context"
	"strings"
	"testing"
)

func TestSafeBaseArgsAndIsSafeRef(t *testing.T) {
	args := SafeBaseArgs()
	if len(args) < 2 || args[len(args)-1] != "core.pager=cat" {
		t.Fatalf("unexpected SafeBaseArgs: %v", args)
	}
	if !IsSafeRef("origin/main") || !IsSafeRef("HEAD~1") {
		t.Fatalf("expected valid refs to pass")
	}
	for _, bad := range []string{"", "-flag", "a..b", "HEAD@{0}", "bad ref"} {
		if IsSafeRef(bad) {
			t.Fatalf("expected IsSafeRef(%q) = false", bad)
		}
	}
}

func TestCappedBufferAndOverflowCallback(t *testing.T) {
	called := 0
	buf := &CappedBuffer{
		Limit: 5,
		OnOverflow: func() {
			called++
		},
	}
	if _, err := buf.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if buf.Overflowed() || called != 0 {
		t.Fatalf("unexpected overflow before limit")
	}
	// Exact boundary write does not overflow.
	if _, err := buf.Write([]byte("de")); err != nil {
		t.Fatal(err)
	}
	if buf.Overflowed() || called != 0 || buf.String() != "abcde" {
		t.Fatalf("boundary mismatch: overflow=%v called=%d got=%q", buf.Overflowed(), called, buf.String())
	}
	if _, err := buf.Write([]byte("fg")); err != nil {
		t.Fatal(err)
	}
	if !buf.Overflowed() || called != 1 || buf.String() != "abcde" {
		t.Fatalf("overflow mismatch: overflow=%v called=%d got=%q", buf.Overflowed(), called, buf.String())
	}
	if _, err := buf.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if called != 1 {
		t.Fatalf("expected OnOverflow once, got %d", called)
	}
}

func TestRunRespectsLimits(t *testing.T) {
	res, err := Run(context.Background(), Options{StdoutLimit: 4, StderrLimit: 1024}, "version")
	if err != nil {
		t.Fatalf("Run(git version) failed: %v", err)
	}
	if !res.Truncated || len(res.Stdout) != 4 || !strings.HasPrefix(res.Stdout, "git ") {
		t.Fatalf("unexpected truncated result: %+v", res)
	}

	resCancel, _ := Run(context.Background(), Options{StdoutLimit: 4, StderrLimit: 1024, CancelOnOverflow: true}, "version")
	if !resCancel.Truncated || len(resCancel.Stdout) != 4 {
		t.Fatalf("unexpected CancelOnOverflow result: %+v", resCancel)
	}
}
