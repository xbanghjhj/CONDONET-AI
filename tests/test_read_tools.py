import os
import subprocess
import unittest
from threading import Thread
from unittest.mock import Mock

import pytest

from app.collector import SocketCollectorProbes
from runner.probe_socket import ProbeServer
from runner.read_tools import ReadOnlyRunner


class ReadOnlyRunnerTest(unittest.TestCase):
    def setUp(self):
        self.execute = Mock()
        self.runner = ReadOnlyRunner("condonet-test", execute=self.execute)

    def test_rejects_unlisted_actions_and_invalid_lab(self):
        for probe in ("guest-portal-http", "guest-camera-tcp", "guest-interface;id", "wan-interface"):
            with self.subTest(probe=probe), self.assertRaises(ValueError):
                self.runner.run(probe)
        with self.assertRaises(ValueError):
            ReadOnlyRunner("lab; id")
        self.execute.assert_not_called()

    def test_fixed_argv_uses_policy_source_and_lab_destination(self):
        self.execute.return_value = subprocess.CompletedProcess([], 0, "CondoNet Portal\n200 0.01", "")
        result = self.runner.run("resident-portal-http")
        argv = self.execute.call_args.args[0]
        self.assertEqual(argv[:5], ("docker", "exec", "--env", "LC_ALL=C", "clab-condonet-test-resident"))
        self.assertEqual(argv[-1], "http://10.60.50.10:80/")
        self.assertNotIn("shell", self.execute.call_args.kwargs)
        self.assertEqual(result.status, "healthy")
        self.assertEqual(result.record()["source_node"], "resident")
        self.assertEqual(result.timestamp.utcoffset().total_seconds(), 0)

    def test_http_success_requires_status_and_body(self):
        for output, reason in (("Unexpected\n200 0.01", "http_body_mismatch"),
                               ("CondoNet Portal\n503 0.01", "http_status")):
            with self.subTest(reason=reason):
                self.execute.return_value = subprocess.CompletedProcess([], 0, output, "")
                result = self.runner.run("resident-portal-http")
                self.assertEqual((result.status, result.reason), ("failed", reason))

    def test_tool_timeout_and_runner_timeout_are_distinct(self):
        self.execute.return_value = subprocess.CompletedProcess([], 28, "\n000 4.0", "")
        result = self.runner.run("guest-wan-http")
        self.assertEqual((result.status, result.reason), ("failed", "probe_timeout"))
        self.assertNotIn("http_status", result.measurements)
        self.execute.side_effect = subprocess.TimeoutExpired("docker", 6)
        result = self.runner.run("guest-wan-http")
        self.assertEqual((result.status, result.reason), ("missing", "runner_timeout"))

    def test_docker_failure_is_missing(self):
        self.execute.return_value = subprocess.CompletedProcess([], 1, "", "Error response from daemon")
        result = self.runner.run("admin-gateway-icmp")
        self.assertEqual((result.status, result.reason), ("missing", "runner_error"))
        self.assertEqual(result.measurements, {})

    def test_interface_without_ipv4_is_observed(self):
        output = ('[{"ifname":"eth1","flags":["UP"],"operstate":"UP",'
                  '"addr_info":[{"family":"inet6","local":"fe80::1","prefixlen":64}]}]')
        self.execute.return_value = subprocess.CompletedProcess([], 0, output, "")
        result = self.runner.run("guest-interface")
        self.assertEqual((result.status, result.evidence["up"], result.evidence["addresses"]),
                         ("healthy", True, []))


@pytest.mark.parametrize("allow", (True, False))
def test_scoped_collector_socket_requires_allowed_uid_and_matching_lab(tmp_path, allow):
    path = tmp_path / "probe.sock"
    lab = "condonet-fixture"
    command = Mock(return_value=subprocess.CompletedProcess([], 0, "CondoNet Portal\n200 0.01", ""))
    runner = ReadOnlyRunner(lab, execute=command)
    allowed_uid = os.getuid() if allow else os.getuid() + 1
    with ProbeServer(path, runner, allowed_uids={allowed_uid}) as server:
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            client = SocketCollectorProbes(lab, path)
            if allow:
                assert client.run("resident-portal-http").status == "healthy"
                wrong_lab = SocketCollectorProbes("other-lab", path)
                assert wrong_lab.run("resident-portal-http").status == "missing"
            else:
                with pytest.raises(ValueError, match="rejected"):
                    client.run("resident-portal-http")
                command.assert_not_called()
        finally:
            server.shutdown()
            worker.join()
