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
