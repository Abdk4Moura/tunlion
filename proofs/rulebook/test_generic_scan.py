"""Each generic form must report the twins the lifecycle audit found. The planted
sources are the shapes of the real ones (names and sentences abbreviated)."""
import unittest

from . import generic_scan as g

SUPERVISOR_A = """
fn supervisor(pid: u32) -> Supervisor {
    match crate::service_manager_for_pid(pid) {
        Some(ServiceManager::SystemdSystem) => return Supervisor::SystemdSystem,
        Some(ServiceManager::SystemdUser) => return Supervisor::SystemdUser,
        None => {}
    }
    match platform::launchd_target_running(pid) { Some(t) => Supervisor::Launchd(t), None => Supervisor::None }
}
"""
SUPERVISOR_B = SUPERVISOR_A.replace("fn supervisor(", "fn supervisor_of(")


class Generic(unittest.TestCase):
    def test_the_same_sentence_in_two_files(self):
        s = '"restart it: tunlion down -y && tunlion up --detach"'
        hits = g.same_literal({"a.rs": f"x({s})", "b.rs": f"y({s})", "c.rs": 'z("short")'})
        self.assertEqual([h[1] for h in hits], [["a.rs", "b.rs"]])

    def test_twin_functions_under_different_names(self):
        hits = g.twin_function({"daemon_version.rs": SUPERVISOR_A, "update_cmd.rs": SUPERVISOR_B})
        self.assertEqual(len(hits), 1)
        self.assertEqual({p for p, _ in hits[0]}, {"daemon_version.rs", "update_cmd.rs"})

    def test_the_same_behaviour_written_with_different_control_flow(self):
        other = """
fn supervisor_of(pid: u32) -> Supervisor {
    match crate::service_manager_for_pid(pid) {
        Some(ServiceManager::SystemdSystem) => return Supervisor::SystemdSystem,
        Some(ServiceManager::SystemdUser) => return Supervisor::SystemdUser,
        None => {}
    }
    if let Some(target) = platform::launchd_target_running(pid) { return Supervisor::Launchd(target); }
    Supervisor::None
}
"""
        hits = g.near_twin_function({"daemon_version.rs": SUPERVISOR_A, "update_cmd.rs": other})
        self.assertEqual([(h[1][0], h[2][0]) for h in hits], [("daemon_version.rs", "update_cmd.rs")])
        unrelated = "fn other_thing(x: u32) -> u32 { let a = compute_total(x); let b = format_label(a); persist_record(b, x); finish_later(a) }"
        self.assertEqual(g.near_twin_function({"a.rs": SUPERVISOR_A, "b.rs": unrelated}), [])

    def test_one_function_in_one_file_is_not_a_twin(self):
        self.assertEqual(g.twin_function({"a.rs": SUPERVISOR_A + SUPERVISOR_B}), [])

    def test_a_reader_called_from_many_files(self):
        files = {f"f{i}.rs": "let x = filament_peerloop::owner_authority::owner_pub(&dir);" for i in range(6)}
        files["g.rs"] = "let y = other::unrelated_thing(1);"
        hits = g.leaf_reader(files)
        self.assertEqual(hits[0][0], "filament_peerloop::owner_authority::owner_pub")
        self.assertEqual(len(hits[0][1]), 6)
        self.assertEqual(g.leaf_reader(files, min_files=7), [])

    def test_a_literal_in_a_script_and_in_code(self):
        lit = "tunlion down --yes && tunlion up --detach --userspace"
        hits = g.script_literal({"update_cmd.rs": f'"{lit}"'}, {"postinstall.sh": f"echo '{lit}'"})
        self.assertEqual(hits[0][1:], (["postinstall.sh"], ["update_cmd.rs"]))


if __name__ == "__main__":
    unittest.main()
