package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

// An edge enrolls once with its token, then proves itself with its own
// credential. Re-issuing enrollment revokes that credential, so a lost edge
// is cut off by enrolling its replacement. Configuration versions only go up,
// and an edge can't confirm a version the controller never issued. If this
// fails, a stolen token or box keeps working, or an edge reports running
// something it was never sent.
func TestEdgeEnrollmentAndConfigVersions(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "ng.db"), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	tok, sec := []byte("token-hash"), []byte("secret-hash")

	if err := st.IssueEdgeEnrollment(ctx, "branch-1", tok); err != nil {
		t.Fatal(err)
	}
	if err := st.EnrollEdge(ctx, "branch-1", []byte("wrong"), sec); !errors.Is(err, ErrNoEdge) {
		t.Fatalf("enrolled with the wrong token: %v", err)
	}
	if err := st.EnrollEdge(ctx, "branch-1", tok, sec); err != nil {
		t.Fatal(err)
	}
	if err := st.EnrollEdge(ctx, "branch-1", tok, []byte("again")); !errors.Is(err, ErrNoEdge) {
		t.Fatalf("an enrollment token worked twice: %v", err)
	}
	if err := st.EdgeAuthorized(ctx, "branch-1", sec); err != nil {
		t.Fatalf("the enrolled credential was refused: %v", err)
	}
	if err := st.EdgeAuthorized(ctx, "branch-2", sec); !errors.Is(err, ErrNoEdge) {
		t.Fatalf("one edge's credential worked for another: %v", err)
	}

	for want := uint64(1); want <= 2; want++ {
		v, err := st.SetEdgeConfig(ctx, "branch-1", []byte("{}"), func(v uint64, _ []byte) ([]byte, error) { return []byte{byte(v)}, nil })
		if err != nil || v != want {
			t.Fatalf("SetEdgeConfig = %d, %v; want %d", v, err, want)
		}
	}
	cfg, v, err := st.EdgeConfig(ctx, "branch-1")
	if err != nil || v != 2 || len(cfg) != 1 || cfg[0] != 2 {
		t.Fatalf("EdgeConfig = %v, %d, %v", cfg, v, err)
	}
	if err := st.ConfirmEdge(ctx, "branch-1", 3, ""); err == nil {
		t.Fatal("confirmed a version never issued")
	}
	if err := st.ConfirmEdge(ctx, "branch-1", 2, `{"errors":{}}`); err != nil {
		t.Fatal(err)
	}
	edges, err := st.Edges(ctx)
	if err != nil || len(edges) != 1 || edges[0].ConfirmedVersion != 2 || edges[0].Enrolled == nil || edges[0].AwaitingEnroll {
		t.Fatalf("Edges = %+v, %v", edges, err)
	}

	if err := st.IssueEdgeEnrollment(ctx, "branch-1", []byte("new-token")); err != nil {
		t.Fatal(err)
	}
	if err := st.EdgeAuthorized(ctx, "branch-1", sec); !errors.Is(err, ErrNoEdge) {
		t.Fatalf("re-issuing enrollment left the old credential working: %v", err)
	}
	if _, v, _ := st.EdgeConfig(ctx, "branch-1"); v != 2 {
		t.Errorf("re-issuing enrollment lost the configuration (version %d)", v)
	}
	if err := st.DeleteEdge(ctx, "branch-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.EdgeConfig(ctx, "branch-1"); !errors.Is(err, ErrNoEdge) {
		t.Fatalf("a deleted edge still has a config: %v", err)
	}
}

// An enrollment token left lying about stops working after a day.
func TestEdgeEnrollmentExpires(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "ng.db"), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if err := st.IssueEdgeEnrollment(ctx, "branch-1", []byte("tok")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.w.Exec(`UPDATE edges SET enroll_expires = 1 WHERE name = 'branch-1'`); err != nil {
		t.Fatal(err)
	}
	if err := st.EnrollEdge(ctx, "branch-1", []byte("tok"), []byte("sec")); !errors.Is(err, ErrNoEdge) {
		t.Fatalf("an expired token enrolled: %v", err)
	}
	// Issuing again starts a new day.
	if err := st.IssueEdgeEnrollment(ctx, "branch-1", []byte("tok2")); err != nil {
		t.Fatal(err)
	}
	if err := st.EnrollEdge(ctx, "branch-1", []byte("tok2"), []byte("sec")); err != nil {
		t.Fatal(err)
	}
}
