"""Safety checks for the opt-in Colima volume setup. Run with unittest."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import colima_compose


class ColimaComposeSafetyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "data").mkdir()
        (self.root / "keys").mkdir()
        self.root_patch = patch.object(colima_compose, "ROOT", self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)

    def test_existing_bind_data_blocks_creation_of_new_volumes(self):
        (self.root / "data" / "task.json").write_text("existing task")
        with patch.object(colima_compose, "docker", return_value=subprocess.CompletedProcess([], 0)) as docker, \
             patch.object(colima_compose, "checked_config"), \
             patch.object(colima_compose, "volume_info", return_value=None):
            with self.assertRaisesRegex(colima_compose.SetupError, "migrate it explicitly"):
                colima_compose.prepare("safe-project", [], create_volumes=True)
        self.assertFalse(any(call.args[:2] == ("volume", "create") for call in docker.call_args_list))

    def test_existing_volume_needs_migration_acknowledgement(self):
        (self.root / "keys" / "secret.key").write_text("existing key")
        def info(name):
            return {"Mountpoint": f"/var/lib/docker/volumes/{name}/_data"}
        with patch.object(colima_compose, "docker", return_value=subprocess.CompletedProcess([], 0)) as docker, \
             patch.object(colima_compose, "checked_config"), \
             patch.object(colima_compose, "volume_info", side_effect=info):
            with self.assertRaisesRegex(colima_compose.SetupError, "--host-data-migrated"):
                colima_compose.prepare("safe-project", [], create_volumes=True)
            _, env = colima_compose.prepare("safe-project", [], host_data_migrated=True, create_volumes=True)
        self.assertFalse(any(call.args[:2] == ("volume", "create") for call in docker.call_args_list))
        self.assertEqual(env["ARTEX_HOST_KEYS_ROOT"], "/var/lib/docker/volumes/safe-project_keys/_data")
        self.assertEqual(env["ARTEX_HOST_WORKSPACE_ROOT"], "/var/lib/docker/volumes/safe-project_data/_data/tasks")

    def test_ps_without_volumes_does_not_create_them(self):
        with patch.object(colima_compose, "docker", return_value=subprocess.CompletedProcess([], 0)) as docker, \
             patch.object(colima_compose, "checked_config"), \
             patch.object(colima_compose, "volume_info", return_value=None):
            self.assertEqual(colima_compose.main(["--project", "safe-project", "--", "ps"]), 0)
        self.assertFalse(any(call.args[:2] == ("volume", "create") for call in docker.call_args_list))
        self.assertTrue(any(call.args[-1] == "ps" for call in docker.call_args_list))

    def test_up_creates_missing_volumes(self):
        created = set()
        def docker(*args, **kwargs):
            if args[:2] == ("volume", "create"):
                created.add(args[-1])
                return subprocess.CompletedProcess([], 0, stdout=args[-1])
            return subprocess.CompletedProcess([], 0)
        def info(name):
            return {"Mountpoint": f"/var/lib/docker/volumes/{name}/_data"} if name in created else None
        with patch.object(colima_compose, "docker", side_effect=docker), \
             patch.object(colima_compose, "checked_config"), \
             patch.object(colima_compose, "volume_info", side_effect=info):
            self.assertEqual(colima_compose.main(["--project", "safe-project", "--", "up", "-d"]), 0)
        self.assertEqual(created, {"safe-project_data", "safe-project_keys", "safe-project_skills"})

    def test_profile_build_and_dry_run_up_do_not_create_volumes(self):
        self.assertFalse(colima_compose.creates_mounts(["--profile", "build-only", "build", "artex-worker"]))
        self.assertFalse(colima_compose.creates_mounts(["--dry-run", "up", "-d"]))
        self.assertTrue(colima_compose.creates_mounts(["--profile", "testing", "run", "artex-worker"]))


if __name__ == "__main__":
    unittest.main()
