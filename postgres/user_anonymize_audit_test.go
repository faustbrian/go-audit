package postgres

import (
	"io/fs"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// The retained-reason count must filter on the action the identity kernel
// writes for admin password set, or a user with legacy reasons would be
// acknowledged as NotApplicable.
func TestRetainedAdminReasonCountMatchesKernelAction(t *testing.T) {
	if got := identity.AdminPasswordSetOperation().OperationID; got != AdminPasswordSetAction {
		t.Fatalf("AdminPasswordSetAction = %q, kernel writes %q", AdminPasswordSetAction, got)
	}
	sql, err := fs.ReadFile(Migrations(), "000017_user_anonymize_audit.sql")
	if err != nil {
		t.Fatal(err)
	}
	want := "r.action = '" + AdminPasswordSetAction + "'"
	if !strings.Contains(string(sql), want) {
		t.Fatalf("migration 000017 does not count %s", want)
	}
}
