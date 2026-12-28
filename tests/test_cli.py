import io
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout, redirect_stderr
from unittest.mock import patch

import githubgraph


class GraphTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = temp.name + '/graph.db'
        self.viewer = 'reader'
        self.repo = {'id': 'P', 'nameWithOwner': 'team/project', 'viewerPermission': 'WRITE',
                     'rulesets': {'totalCount': 1}, 'defaultBranchRef': {'name': 'release/v1'}}
        self.repos = [self.repo, {'id': 'S', 'nameWithOwner': 'reader/site', 'isPrivate': True}]
        self.links = {'P': {}, 'S': {}}
        self.protection = 'true'
        gh = patch.object(githubgraph, 'run_gh', side_effect=self.gh)
        gh.start()
        self.addCleanup(gh.stop)

    def gh(self, args):
        if any(a.startswith('ids[]=') for a in args):
            ids = [a[6:] for a in args if a.startswith('ids[]=')]
            return 0, json.dumps({'data': {'nodes': [
                None if self.links[i] is None else {'id': i, **self.links[i]} for i in ids]}}), ''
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

    def test_find_links(self):
        for path, text, expected in (
            ('.github/workflows/ci.yml', '- uses: actions/checkout@v4\n  uses: "a/b/.github/workflows/x.yml@main"\n'
             '  # uses: no/no@v1\n  uses: ./local\n  uses: docker://no/no', {'actions/checkout', 'a/b'}),
            ('renovate.json', '{"extends": ["github>a/b:base", "local>a/c", "config:recommended"]}', {'a/b', 'a/c'}),
            ('package.json', '{"repository": "github:no/no", "dependencies": {"x": "github:a/b#v1", "y": "^1.0.0",'
             ' "z": "git+https://github.com/a/c.git", "w": "workspace:*", "v": "file:../no"}}', {'a/b', 'a/c'}),
            ('pyproject.toml', 'Homepage = "https://github.com/no/no"\nx = { git = "https://github.com/a/b.git" }', {'a/b'}),
            ('go.mod', 'module github.com/no/no\nrequire (\n\tgithub.com/a/b/v2 v2.0.0\n\tgithub.com/no/no v1.0.0 // indirect\n)', {'a/b'}),
            ('.gitmodules', '\turl = git@github.com:a/b.git', {'a/b'}),
            ('package.json', 'broken', set()),
        ):
            with self.subTest(path=path, text=text):
                self.assertEqual(githubgraph.find_links(path, text), expected)

    def test_impact_people_map(self):
        checkout = {'name': 'ci.yml', 'object': {'text': '- uses: Actions/Checkout@v4\n- uses: Reader/Site@v1'}}
        self.links = {
            'P': {'workflows': {'entries': [checkout]},
                  'pullRequests': {'nodes': [{'author': {'__typename': 'Bot', 'login': 'helper'}}, {'author': None}]}},
            'S': {'f0': {'text': '{"extends": ["github>shared/config"]}'},
                  'defaultBranchRef': {'target': {'history': {'nodes': [
                      {'author': {'user': {'login': 'helper[bot]'}}}, {'author': {'user': {'login': 'reader'}}},
                      {'author': {'user': None}}]}}}}}
        self.cli('scan')
        found = json.loads(self.cli('impact', 'SHARED/config', '--json'))
        self.assertTrue(found['complete'])
        self.assertEqual([(f['repo'], f['direct'], f['files']) for f in found['affected']],
                         [('reader/site', True, ['renovate.json']),
                          ('team/project', False, ['.github/workflows/ci.yml'])])
        self.assertIn('1 direct, 0 indirect', self.cli('impact', 'actions/checkout'))
        self.cli('impact', 'no/such', status=1)
        people, bots = self.cli('people').split('Bots\n')
        self.assertIn('reader: commits in 1, pull requests in 0', people)
        self.assertIn('helper: commits in 1, pull requests in 1', bots)
        self.assertNotIn('COMMITS', self.cli('lose', 'reader'))
        self.assertNotIn('shared/config', self.cli('map'))
        self.assertIn('-->|renovate|', self.cli('map', '--external'))

        self.links['S'] = {}
        self.cli('scan')
        diff = self.cli('diff', status=1)
        self.assertIn('- repo:reader/site -[DEPENDS_ON]-> repo:shared/config (renovate.json)', diff)
        self.assertNotIn('COMMITS', diff)
        self.links['P'] = None
        self.cli('scan')
        self.assertIn('+0 / -0', self.cli('diff'))
        self.assertFalse(json.loads(self.cli('impact', 'reader/site', '--json'))['complete'])

    def test_database_from_0_1(self):
        old = githubgraph.SCHEMA + "INSERT INTO snapshots VALUES (1, 'then', 'reader', 0);"
        with closing(sqlite3.connect(self.db)) as conn:
            conn.executescript(old)
        self.cli('scan')
        self.assertNotIn('DEPENDS_ON', self.cli('diff', status=1))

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
