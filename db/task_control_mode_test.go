package db

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestTaskControlModeFailsBeforePersistence(t *testing.T) {
	opts := TaskCreateOptions{ControlMode: ControlModeExternal, CompanyIDs: []int64{1}}
	for _, tc := range []struct {
		mode  string
		check func() error
		want  error
	}{
		{"unexpected", nil, ErrControlModeInvalid},
		{ControlModeExternal, nil, ErrExternalSandbox},
		{ControlModeExternal, func() error { return errors.New("offline") }, ErrExternalSandbox},
	} {
		opts.ControlMode, opts.CheckExternalSandbox = tc.mode, tc.check
		if _, err := (&DB{}).CreateTaskWithOptions("fixture", "offline", opts); !errors.Is(err, tc.want) {
			t.Errorf("mode %q: got %v, want %v", tc.mode, err, tc.want)
		}
	}
}

func TestTaskControlModePersistenceAndArchive(t *testing.T) {
	d, err := Open(scratchDSN(t, "control_mode"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	legacy, err := d.CreateTask("default", "offline", nil, 0, 0)
	if err != nil || legacy.ControlMode != ControlModeInternal {
		t.Fatalf("legacy: %+v %v", legacy, err)
	}
	empty, _, err := d.Companies().UpsertCompany("No grants", "")
	if err != nil {
		t.Fatal(err)
	}
	opts := TaskCreateOptions{ControlMode: ControlModeExternal, CompanyIDs: []int64{empty}, CheckExternalSandbox: func() error { return nil }}
	if _, err = d.CreateTaskWithOptions("empty", "offline", opts); !errors.Is(err, ErrExternalScope) {
		t.Fatalf("empty grants: %v", err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM explorations WHERE description='empty'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("failed creation left %d explorations: %v", n, err)
	}
	cid, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Approved", "", []ScopeInput{{Kind: "domain", Value: "example.test"}}, "fixture", true)
	if err != nil {
		t.Fatal(err)
	}
	opts.CompanyIDs = []int64{cid}
	task, err := d.CreateTaskWithOptions("external", "offline", opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.ReplaceTaskLLMProfiles(task.ID, nil, 0); !errors.Is(err, ErrExternalLLM) {
		t.Fatalf("profile change: %v", err)
	}
	for _, set := range []string{"target_gate=false", "turbo=true", "control_mode='typo'"} {
		if _, err := d.Exec("UPDATE tasks SET "+set+" WHERE id=$1", task.ID); err == nil {
			t.Fatalf("accepted %s", set)
		}
	}
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claim := func(state string) {
		t.Helper()
		job, err := d.ClaimTaskArchiveJob(t.Context())
		if err != nil || job == nil || job.ID != archive.ID || job.State != state {
			t.Fatalf("archive job: %+v %v", job, err)
		}
	}
	claim(Archiving)
	snap, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snap, "/tmp/fixture.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claim(Restoring)
	original := snap.Tables["tasks"]
	rows, err := decodeArchiveRows(original)
	if err != nil || len(rows) != 1 {
		t.Fatalf("task snapshot: %v %v", rows, err)
	}
	delete(rows[0], "control_mode")
	snap.Tables["tasks"], err = json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snap, 0); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatalf("missing external mode: %v", err)
	}
	snap.Tables["tasks"] = original
	if _, err := d.RestoreTaskArchive(archive.ID, snap, 0); err != nil {
		t.Fatal(err)
	}
	restored, err := d.GetTask(task.ID)
	if err != nil || restored == nil || !restored.Paused || restored.ControlMode != ControlModeExternal || !restored.TargetGate || restored.Turbo {
		t.Fatalf("restored: %+v %v", restored, err)
	}
}
