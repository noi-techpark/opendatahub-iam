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
	one := func() *int64 { v := int64(1); return &v }

	if _, _, err := st.DataEntry(ctx, user, "doc"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("absent: %v", err)
	}
	if _, err := st.PutData(ctx, user, "doc", []byte(`{"a":1}`), Precondition{Version: one()}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("version on an absent namespace: %v", err)
	}
	if v, err := st.PutData(ctx, user, "doc", []byte(`{"a":1}`), Precondition{Absent: true}); err != nil || v != 1 {
		t.Fatalf("create: %d, %v", v, err)
	}
	if _, err := st.PutData(ctx, user, "doc", []byte(`{"a":2}`), Precondition{Absent: true}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("create over an existing one: %v", err)
	}
	if v, err := st.PutData(ctx, user, "doc", []byte(`{"a":2}`), Precondition{Version: one()}); err != nil || v != 2 {
		t.Fatalf("matching version: %d, %v", v, err)
	}
	if _, err := st.PutData(ctx, user, "doc", []byte(`{"a":3}`), Precondition{Version: one()}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("stale version: %v", err)
	}
	if v, err := st.PutData(ctx, user, "doc", []byte(`{"a":3}`), Precondition{Exists: true}); err != nil || v != 3 {
		t.Fatalf("exists: %d, %v", v, err)
	}
	if v, err := st.PutData(ctx, user, "doc", []byte(`{"a":4}`), Precondition{}); err != nil || v != 4 {
		t.Fatalf("unconditional: %d, %v", v, err)
	}
	data, v, err := st.DataEntry(ctx, user, "doc")
	if err != nil || v != 4 || string(data) != `{"a": 4}` {
		t.Fatalf("read back: %s %d %v", data, v, err)
	}
}
