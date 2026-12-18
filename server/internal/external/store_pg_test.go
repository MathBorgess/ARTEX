package external

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestExternalBrokerReadsFrozenCompanyGrant(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	companyID, _, _, _, _, err := pg.Companies().CreateCompanyWithScope(
		"External grant fixture", "", []db.ScopeInput{{Kind: "domain", Value: "company.example.test"}}, "fixture", true,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = pg.Exec(`DELETE FROM companies WHERE id=$1`, companyID) }()
	row, err := pg.CreateTaskWithOptions("company.example.test", "inspect fixture", db.TaskCreateOptions{
		ControlMode: db.ControlModeExternal, CompanyIDs: []int64{companyID},
		CheckExternalSandbox: func() error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.DeleteTask(row.ID) }()
	called := false
	if err := (postgres{db: pg.DB}).update(t.Context(), row.ID, func(scope task, _ *ledger) error {
		called = true
		if !scope.Scope["company.example.test"] {
			t.Errorf("frozen company grant missing from broker scope: %#v", scope.Scope)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("broker did not load the task")
	}
}
