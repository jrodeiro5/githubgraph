import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch

import githubgraph


class GraphTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = temp.name + '/graph.db'
        self.viewer = 'reader'
        self.repo = {'nameWithOwner': 'team/project', 'viewerPermission': 'WRITE',
                     'rulesets': {'totalCount': 1}, 'defaultBranchRef': {'name': 'release/v1'}}
        self.repos = [self.repo, {'nameWithOwner': 'reader/site', 'isPrivate': True}]
        self.protection = 'true'
        gh = patch.object(githubgraph, 'run_gh', side_effect=self.gh)
        gh.start()
        self.addCleanup(gh.stop)

    def gh(self, args):
        if args[:2] == ['api', 'graphql']:
            pages = [{'data': {'viewer': {'login': self.viewer, 'repositories': {'nodes': [r]}}}}
                     for r in self.repos]
            return 0, json.dumps(pages), ''
        if args[0] == 'secure':
            return 0, '\u2717 Branch Protection\n\u2713 Code Scanning', ''
        if args[1].endswith('/branches/release%2Fv1'):
            return 0, self.protection, ''
        if 'code-scanning' in args[1]:
            return 0, '100\n7\n' if '--paginate' in args else '100\n', ''
        if 'dependabot' in args[1]:
            return 1, '', 'not authorized'
        self.fail(args)

    def cli(self, *args, status=0):
        out, err = io.StringIO(), io.StringIO()
        with patch('sys.argv', ['githubgraph', '--db', self.db, *args]), redirect_stdout(out), redirect_stderr(err):
            try:
                code = githubgraph.main()
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, status, err.getvalue())
        return out.getvalue()

    def test_security_and_access(self):
        self.cli('scan', '--with-secure')
        data = json.loads(self.cli('posture', 'team/project', '--json'))
        self.assertEqual(data['code_scanning_open'], 107)
        self.assertIsNone(data['dependabot_open'])
        self.assertTrue(data['branch_protected'])
        self.assertEqual(data['secure_enabled'], 2)
        self.assertIn('OWNS -> repo:team/project', self.cli('lose', 'team'))
        findings = json.loads(self.cli('audit', '--json', status=1))['findings']
        self.assertEqual({f['kind'] for f in findings}, {'third-party-write:write', 'code-scanning-open:107'})

    @unittest.skipIf(os.name == 'nt', 'POSIX permissions')
    def test_database_is_private(self):
        self.cli('scan')
        self.assertEqual(os.stat(self.db).st_mode & 0o077, 0)

    def test_version(self):
        self.assertRegex(self.cli('--version'), r'^githubgraph \d+\.\d+\.\d+')

    def test_unrelated_ruleset(self):
        self.protection = 'false'
        self.cli('scan')
        self.assertIn('public-no-branch-protection', self.cli('audit', status=1))

    def test_permission_change(self):
        self.cli('scan')
        self.cli('scan')
        self.assertIn('+0 / -0', self.cli('diff'))
        self.repo['viewerPermission'] = 'READ'
        self.cli('scan')
        diff = self.cli('diff', status=1)
        self.assertIn('(WRITE)', diff)
        self.assertIn('(READ)', diff)

    def test_incomparable_snapshots(self):
        self.cli('scan')
        self.viewer = 'other'
        self.cli('scan')
        self.cli('diff', status=2)
        self.cli('scan', '--limit', '1')
        self.cli('diff', status=2)

    def test_failed_inventory_preserves_previous_snapshot(self):
        self.cli('scan')
        self.repos = []
        self.cli('scan', status=2)
        self.assertEqual(json.loads(self.cli('posture', 'team/project', '--json'))['snapshot'], 1)
