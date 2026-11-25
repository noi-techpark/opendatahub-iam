package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

// openTest needs a throwaway Postgres in IAM_TEST_DATABASE_URL; without it
// the test is skipped, as `make test` starts no database.
func openTest(t *testing.T) *Store {
	t.Helper()
	url := os.Getenv("IAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("IAM_TEST_DATABASE_URL is not set")
	}
	st, err := Open(context.Background(), url, Options{StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

func TestLocale(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	const user = "store-test-locale"
	if err := st.UpsertUser(ctx, user, "locale", ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = st.db.Exec(ctx, `delete from users where id = $1`, user) })

	if got, err := st.Locale(ctx, user); err != nil || got != nil {
		t.Fatalf("new user: %v, %v", got, err)
	}
	it := "it"
	if err := st.SetLocale(ctx, user, &it); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Locale(ctx, user); err != nil || got == nil || *got != "it" {
		t.Fatalf("after set: %v, %v", got, err)
	}

	if err := st.UpsertUser(ctx, user, "renamed", "a@example.org"); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Locale(ctx, user); got == nil || *got != "it" {
		t.Errorf("a later sign-in reset the locale: %v", got)
	}

	data, err := st.Data(ctx, user, nil)
	if err != nil || len(data) != 0 {
		t.Errorf("the locale leaked into user data: %v, %v", data, err)
	}

	if err := st.SetLocale(ctx, user, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Locale(ctx, user); got != nil {
		t.Errorf("not cleared: %q", *got)
	}

	if _, err := st.Locale(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
	if err := st.SetLocale(ctx, "nobody", &it); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
}

func TestDataVersionsAndPreconditions(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	const user = "store-test-data"
	if err := st.UpsertUser(ctx, user, "data", ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = st.db.Exec(ctx, `delete from users where id = $1`, user) })
	at := func(v int64) *int64 { return &v }

	if _, _, err := st.DataEntry(ctx, user, "doc"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("absent: %v", err)
	}
	if _, err := st.PutData(ctx, user, "doc", []byte(`{"a":1}`), Precondition{Version: at(1)}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("version on an absent namespace: %v", err)
	}
	v1, err := st.PutData(ctx, user, "doc", []byte(`{"a":1}`), Precondition{Absent: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutData(ctx, user, "doc", []byte(`{"a":2}`), Precondition{Absent: true}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("create over an existing one: %v", err)
	}
	v2, err := st.PutData(ctx, user, "doc", []byte(`{"a":2}`), Precondition{Version: &v1})
	if err != nil || v2 <= v1 {
		t.Fatalf("matching version: %d, %v", v2, err)
	}
	if _, err := st.PutData(ctx, user, "doc", []byte(`{"a":3}`), Precondition{Version: &v1}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("stale version: %v", err)
	}
	v3, err := st.PutData(ctx, user, "doc", []byte(`{"a":3}`), Precondition{Exists: true})
	if err != nil || v3 <= v2 {
		t.Fatalf("exists: %d, %v", v3, err)
	}
	v4, err := st.PutData(ctx, user, "doc", []byte(`{"a":4}`), Precondition{})
	if err != nil || v4 <= v3 {
		t.Fatalf("unconditional: %d, %v", v4, err)
	}
	data, v, err := st.DataEntry(ctx, user, "doc")
	if err != nil || v != v4 || string(data) != `{"a": 4}` {
		t.Fatalf("read back: %s %d %v", data, v, err)
	}

	// A namespace written again after a delete never comes back to a version a client still holds.
	if err := st.DeleteData(ctx, user, "doc"); err != nil {
		t.Fatal(err)
	}
	v5, err := st.PutData(ctx, user, "doc", []byte(`{"a":5}`), Precondition{Absent: true})
	if err != nil || v5 <= v4 {
		t.Fatalf("after a delete: %d, %v", v5, err)
	}
	if _, err := st.PutData(ctx, user, "doc", []byte(`{"a":6}`), Precondition{Version: &v4}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("a version from before the delete was accepted: %v", err)
	}
}
