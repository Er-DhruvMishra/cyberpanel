"""The setup script's "hosts" step: the server's hostname must resolve to its public IP, never loopback."""
import os
import subprocess
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'indianscloud_server_setup.sh')


def run_hosts(hosts_text, hostname='indianscloud.com', ip='150.241.245.94'):
    d = tempfile.mkdtemp()
    hosts, ipfile = os.path.join(d, 'hosts'), os.path.join(d, 'machineIP')
    with open(hosts, 'w') as handle:
        handle.write(hosts_text)
    with open(ipfile, 'w') as handle:
        handle.write(ip + '\n')
    env = dict(os.environ, INDIANSCLOUD_HOSTS_FILE=hosts, INDIANSCLOUD_MACHINE_IP_FILE=ipfile,
               INDIANSCLOUD_HOSTNAME=hostname)
    subprocess.run(['bash', '-c', 'source "$1"; LOG=/dev/null; step_hosts', 'test', SCRIPT], env=env, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with open(hosts) as handle:
        return handle.read(), sorted(os.listdir(d))


class HostsStep(unittest.TestCase):

    def test_hostname_moved_off_loopback(self):
        text, files = run_hosts('127.0.0.1   localhost localhost.localdomain indianscloud.com\n'
                                '::1         localhost localhost6\n'
                                '150.241.245.94 indianscloud.com\n')
        first = text.splitlines()[0].split()
        self.assertEqual(first[0], '127.0.0.1')
        self.assertNotIn('indianscloud.com', first)
        self.assertIn('150.241.245.94 indianscloud.com', text)
        self.assertEqual(text.count('indianscloud.com'), 1)
        self.assertTrue(any(f.startswith('hosts.bak-indianscloud-') for f in files))

    def test_public_line_added_when_missing(self):
        text, _ = run_hosts('127.0.0.1 localhost indianscloud.com\n::1 localhost\n')
        self.assertTrue(text.rstrip('\n').endswith('150.241.245.94 indianscloud.com'))
        self.assertNotIn('indianscloud.com', text.splitlines()[0])

    def test_already_correct_is_untouched(self):
        original = '127.0.0.1 localhost\n::1 localhost\n150.241.245.94 indianscloud.com\n# note\n0.0.0.0 bad.example\n'
        text, files = run_hosts(original)
        self.assertEqual(text, original)
        self.assertFalse(any(f.startswith('hosts.bak') for f in files))

    def test_comments_and_other_entries_kept(self):
        text, _ = run_hosts('127.0.0.1 localhost indianscloud.com\n# malware block\n0.0.0.0 bad.example\n')
        self.assertIn('# malware block', text)
        self.assertIn('0.0.0.0 bad.example', text)

    def test_short_or_private_names_left_alone(self):
        original = '127.0.0.1 localhost myserver\n'
        self.assertEqual(run_hosts(original, hostname='myserver')[0], original)
        self.assertEqual(run_hosts(original, hostname='host.example.com', ip='10.0.0.5')[0], original)
