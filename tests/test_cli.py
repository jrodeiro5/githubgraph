import io
import json
import os
import re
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
        self.tmp = temp.name
        self.db = temp.name + '/graph.db'
        self.viewer = 'reader'
        self.repo = {'id': 'P', 'nameWithOwner': 'team/project', 'viewerPermission': 'WRITE',
                     'rulesets': {'totalCount': 1}, 'defaultBranchRef': {'name': 'release/v1'}}
        self.repos = [self.repo, {'id': 'S', 'nameWithOwner': 'reader/site', 'isPrivate': True}]
        self.links = {'P': {}, 'S': {}}
        self.mentions, self.outside, self.trees, self.hooks = [], {}, {}, []
        self.protection, self.apps, self.orgs, self.org_rules = 'true', [], [], {}
        gh = patch.object(githubgraph, 'run_gh', side_effect=self.gh)
        gh.start()
        self.addCleanup(gh.stop)

    @staticmethod
    def endpoint(args):
        """The gh api endpoint, which now comes after a `--` separator."""
        return args[args.index('--') + 1] if '--' in args else args[1]

    def gh(self, args):
        if any(a.startswith('ids[]=') for a in args):
            ids = [a[6:] for a in args if a.startswith('ids[]=')]
            return 0, json.dumps({'data': {'nodes': [
                None if self.links[i] is None else {'id': i, **self.links[i]} for i in ids]}}), ''
        if 'search/code' in args:
            return (0, json.dumps({'items': self.mentions}), '') if self.mentions is not None else (1, '', 'limited')
        if args[-1].startswith('query={ r0:'):
            names = re.findall(r'(r\d+): repository\(owner: "(.+?)", name: "(.+?)"\)', args[-1])
            data = {alias: self.outside.get(f'{o}/{n}', {'nameWithOwner': f'{o}/{n}', 'isArchived': False})
                    for alias, o, n in names}
            errors = [{'type': 'NOT_FOUND', 'path': [alias]} for alias, node in data.items() if node is None]
            return int(bool(errors)), json.dumps({'data': data, 'errors': errors}), ''
        if '/git/trees/' in self.endpoint(args):
            tree = self.trees.get(self.endpoint(args).split('/git/')[0][6:], {})
            if tree is None:
                return 1, '', 'failed'
            return 0, json.dumps({'truncated': False, 'tree': [
                {'path': p, 'sha': s, 'type': 'blob', 'mode': '100644', 'size': 9} for p, s in tree.items()]}), ''
        if self.endpoint(args).startswith('user/orgs'):
            return (0, json.dumps([[{'login': o} for o in self.orgs]]), '') if self.orgs is not None else (1, '', 'no scope')
        if '/installations' in self.endpoint(args):
            return (0, json.dumps([{'installations': [a]} for a in self.apps]), '') if self.apps is not None else (1, '', 'not owner')
        if '/hooks' in self.endpoint(args):
            return (0, json.dumps(self.hooks), '') if self.hooks is not None else (1, '', 'not authorized')
        if self.endpoint(args).startswith('orgs/'):
            org = self.endpoint(args)[5:]
            rules = self.org_rules.get(org)
            return (0, json.dumps(rules), '') if rules is not None else (1, '', 'not authorized')
        if args[:2] == ['api', 'graphql']:
            pages = [{'data': {'viewer': {'login': self.viewer, 'repositories': {'nodes': [r]}}}}
                     for r in self.repos]
            return 0, json.dumps(pages), ''
        if args[0] == 'secure':
            return 0, '\u2717 Branch Protection\n\u2713 Code Scanning', ''
        if self.endpoint(args).endswith('/branches/release%2Fv1'):
            return 0, self.protection, ''
        if 'code-scanning' in self.endpoint(args):
            return 0, '100\n7\n' if '--paginate' in args else '100\n', ''
        if 'dependabot' in self.endpoint(args):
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

    def test_administered_org_is_own(self):
        for name, admin in (('own-org/app', True), ('client-org/site', False)):
            org = name.split('/')[0]
            self.repos.append({'id': org, 'nameWithOwner': name, 'isPrivate': True, 'viewerPermission': 'ADMIN',
                               'owner': {'login': org, 'viewerCanAdminister': admin}})
            self.links[org] = {}
        self.cli('scan')
        self.assertFalse(json.loads(self.cli('posture', 'own-org/app', '--json'))['third_party'])
        self.assertTrue(json.loads(self.cli('posture', 'client-org/site', '--json'))['third_party'])
        kinds = {(f['kind'], f.get('repo')) for f in json.loads(self.cli('audit', '--json', status=1))['findings']}
        self.assertIn(('third-party-write:admin', 'client-org/site'), kinds)
        self.assertNotIn(('third-party-write:admin', 'own-org/app'), kinds)

    @unittest.skipIf(os.name == 'nt', 'POSIX permissions')
    def test_database_is_private(self):
        self.cli('scan')
        self.assertEqual(os.stat(self.db).st_mode & 0o077, 0)
        self.db = os.path.join(self.tmp, 'nested', 'graph.db')
        self.cli('scan')
        self.assertEqual(os.stat(os.path.dirname(self.db)).st_mode & 0o077, 0)

    def test_scan_filters(self):
        self.repos.append({'id': 'A', 'nameWithOwner': 'acme/tool', 'owner': {'login': 'acme'},
                           'viewerPermission': 'READ'})
        self.links['A'] = {}
        self.cli('scan', '--no-private', '--exclude-org', '@ACME')
        reader = self.cli('lose', 'reader')
        self.assertIn('team/project', reader)
        self.assertNotIn('reader/site', reader)
        self.assertIn('no edges for account:acme', self.cli('lose', 'acme'))
        self.cli('scan', '--no-private', '--exclude-org', 'acme')
        self.assertIn('+0 / -0', self.cli('diff'))
        self.cli('scan', '--exclude-org', 'acme')
        self.cli('diff', status=2)

    def test_excluded_repositories_stay_out_of_the_database(self):
        self.links['P'] = {'f0': {'text': '{"extends": ["github>reader/site:base", "github>other/config:base"]}'}}
        self.cli('scan', '--no-private')
        self.assertNotIn('reader/site', self.cli('map', '--external'))
        affected = json.loads(self.cli('impact', 'other/config', '--json'))['affected']
        self.assertEqual([(f['repo'], f['direct']) for f in affected], [('team/project', True)])

    def test_old_snapshot_table_gains_filters(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.executescript("CREATE TABLE snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT,"
                               " taken_at TEXT NOT NULL, viewer TEXT NOT NULL, partial INTEGER NOT NULL);")
        self.assertIn('snapshot #1', self.cli('scan'))
        self.assertIn('snapshot #2', self.cli('scan'))
        self.assertIn('+0 / -0', self.cli('diff'))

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

    def test_copies(self):
        third = {'id': 'T', 'nameWithOwner': 'reader/tool', 'defaultBranchRef': {'name': 'main'}}
        self.repos[1]['defaultBranchRef'] = {'name': 'main'}
        self.repos.append(third)
        self.links['T'] = {}
        self.trees = {'team/project': {'ci.yml': 'a', 'README.md': 'x', 'LICENSE': 'l', 'old/run.sh': 'r'},
                      'reader/site': {'ci.yml': 'a', 'README.md': 'y', 'LICENSE': 'l', 'run.sh': 'r'},
                      'reader/tool': {'ci.yml': 'b', 'README.md': 'z'}}
        self.cli('scan')
        out = self.cli('copies')
        self.assertIn('2 reader/site = team/project', out)
        self.assertIn('ci.yml: 3 repositories, 2 versions, the most common in 2', out)
        self.assertNotIn('README', out)
        self.assertNotIn('LICENSE', out)
        one = self.cli('copies', 'Reader/Site')
        self.assertIn('ci.yml: same in team/project; different in reader/tool', one)
        self.assertIn('run.sh: same in team/project', one)
        self.assertIn('ci.yml: different in reader/site, team/project', self.cli('copies', 'reader/tool'))
        self.cli('copies', 'no/such', status=1)

    def test_hosts(self):
        self.repos[1].update(viewerPermission='ADMIN', homepageUrl='https://site.example/docs')
        self.cli('scan')
        self.hooks = [{'config': {'url': 'https://user:pw@ci.example/in?token=hush'}, 'active': True,
                       'last_response': {'code': 502}}]
        self.cli('scan')
        out = self.cli('hosts')
        self.assertIn('ci.example\n    webhooks from reader/site (last delivery 502)', out)
        self.assertIn('site.example\n    homepage of reader/site', out)
        self.assertIn('+ repo:reader/site -[NOTIFIES]-> host:ci.example', self.cli('diff', status=1))
        with open(self.db, 'rb') as db:
            self.assertNotIn(b'hush', db.read())
        self.hooks = None
        self.cli('scan')
        self.assertIn('+0 / -0', self.cli('diff'))

    def test_stale(self):
        self.repos[1]['isArchived'] = True
        self.links['P'] = {'workflows': {'entries': [{'name': 'ci.yml', 'object': {
            'text': '- uses: old/action@v1\n- uses: dead/action@v1\n- uses: gone/action@v1\n- uses: fine/action@v1'}}]}}
        self.outside = {'old/action': {'nameWithOwner': 'new/action', 'isArchived': False},
                        'dead/action': {'nameWithOwner': 'dead/action', 'isArchived': True}, 'gone/action': None}
        self.mentions = [{'repository': {'full_name': 'team/project'}, 'path': 'docs/a.md',
                          'text_matches': [{'fragment': 'see https://github.com/team/project and https://github.com/reader/site.git.'}]}]
        self.cli('scan')
        out = self.cli('stale', status=1)
        self.assertIn('old/action: now new/action; used by team/project/.github/workflows/ci.yml', out)
        self.assertIn('dead/action: archived; used by', out)
        self.assertIn('gone/action: not found or not visible; used by', out)
        self.assertIn('4 outdated references', out)
        self.assertNotIn('fine/action', out)
        self.assertIn('1 direct', self.cli('impact', 'new/action'))

    def test_failed_reads_are_not_empty_results(self):
        self.repo['viewerPermission'] = 'ADMIN'
        self.trees, self.hooks, self.mentions = {'team/project': None}, None, None
        self.cli('scan')
        for command, what in (('copies', 'files'), ('hosts', 'webhooks')):
            err = io.StringIO()
            with patch('sys.argv', ['githubgraph', '--db', self.db, command]), redirect_stdout(io.StringIO()), redirect_stderr(err):
                githubgraph.main()
            self.assertIn(f'{what} not read in', err.getvalue())

    def test_database_from_0_1(self):
        old = githubgraph.SCHEMA + "INSERT INTO snapshots (id, taken_at, viewer, partial) VALUES (1, 'then', 'reader', 0);"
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

    def test_organization_apps(self):
        def audit(status=1):
            return [(f['kind'], f['org'], f.get('app'))
                    for f in json.loads(self.cli('audit', '--json', status=status))['findings']
                    if 'org' in f and f['kind'] != 'org-rules-unknown']

        self.repo['owner'] = {'__typename': 'Organization', 'login': 'team'}
        self.apps = None
        self.cli('scan')
        self.assertEqual(audit(), [('apps-unknown', 'team', None)])
        app = {'app_slug': 'builder', 'repository_selection': 'all', 'suspended_at': None,
               'permissions': {'metadata': 'read', 'contents': 'write', 'issues': 'write'}}
        self.apps = [app, {**app, 'app_slug': 'tracker', 'permissions': {'issues': 'write'}},
                     {**app, 'app_slug': 'narrow', 'repository_selection': 'selected'},
                     {**app, 'app_slug': 'paused', 'suspended_at': 'then'}]
        self.cli('scan')
        self.assertIn('+0 / -0', self.cli('diff'))  # the first list is not a change
        self.assertEqual(audit(), [('app-write-all-repos:contents', 'team', 'builder')])
        self.assertIn('app-write-all-repos:contents: builder on team', self.cli('audit', status=1))
        app['permissions']['workflows'] = 'write'
        self.apps = self.apps[:3]
        self.cli('scan')
        diff = self.cli('diff', status=1)
        self.assertIn('+ app:builder -[INSTALLED_ON]-> account:team (all repositories; write: contents, issues, workflows; read: metadata)', diff)
        self.assertIn('- app:paused', diff)
        self.assertNotIn('tracker', diff)
        self.apps = None
        self.cli('scan')
        self.assertIn('+0 / -0', self.cli('diff'))
        self.apps, self.orgs = [app], None
        self.cli('scan')
        self.assertEqual([org for _, org, _ in audit()], ['team'])
        self.orgs = ['Empty', 'team']
        self.cli('scan')
        self.assertEqual([org for _, org, _ in audit()], ['Empty', 'team'])
        self.cli('scan', '--exclude-org', 'team', '--exclude-org', 'empty')
        self.assertEqual(audit(status=0), [])

    def test_incomparable_snapshots(self):
        self.cli('scan')
        self.viewer = 'other'
        self.cli('scan')
        self.cli('diff', status=2)
        self.cli('scan', '--limit', '1')
        self.cli('diff', status=2)

    def test_audit_warns_when_security_not_scanned(self):
        self.cli('scan')
        text = self.cli('audit', status=1)
        self.assertIn('[warn] security-not-scanned: 1 active public repo(s) (run: githubgraph scan --with-secure)', text)
        findings = json.loads(self.cli('audit', '--json', status=1))['findings']
        self.assertIn({'severity': 'warn', 'kind': 'security-not-scanned', 'repos': 1}, findings)

        self.cli('scan', '--with-secure')
        findings = json.loads(self.cli('audit', '--json', status=1))['findings']
        self.assertFalse(any(f['kind'] == 'security-not-scanned' for f in findings))

    def test_org_rules(self):
        self.orgs = ['open-org', 'strict-org', 'partial-org', 'blind-org', 'skip-org']
        self.org_rules = {
            'open-org': {
                'two_factor_requirement_enabled': False,
                'members_can_delete_repositories': True,
                'members_can_change_repo_visibility': True,
            },
            'strict-org': {
                'two_factor_requirement_enabled': True,
                'members_can_delete_repositories': False,
                'members_can_change_repo_visibility': False,
            },
            'partial-org': {
                'two_factor_requirement_enabled': True,
                'members_can_delete_repositories': None,
            },
            'blind-org': None,
            'skip-org': {
                'two_factor_requirement_enabled': False,
                'members_can_delete_repositories': True,
                'members_can_change_repo_visibility': True,
            },
        }
        self.cli('scan', '--with-secure', '--exclude-org', 'skip-org')
        text = self.cli('audit', status=1)
        self.assertIn('[warn] org-no-2fa-required: open-org', text)
        self.assertIn('[warn] org-members-can-delete-repos: open-org', text)
        self.assertIn('[warn] org-members-can-change-visibility: open-org', text)
        self.assertIn('[info] org-delete-repos-unknown: partial-org', text)
        self.assertIn('[info] org-change-visibility-unknown: partial-org', text)
        self.assertIn('[info] org-rules-unknown: blind-org', text)
        self.assertNotIn('strict-org', text)
        self.assertNotIn('skip-org', text)

        findings = json.loads(self.cli('audit', '--json', status=1))['findings']
        by_org = {(f['org'], f['kind'], f['severity']) for f in findings if 'org' in f}
        self.assertEqual(by_org, {
            ('open-org', 'org-no-2fa-required', 'warn'),
            ('open-org', 'org-members-can-delete-repos', 'warn'),
            ('open-org', 'org-members-can-change-visibility', 'warn'),
            ('partial-org', 'org-delete-repos-unknown', 'info'),
            ('partial-org', 'org-change-visibility-unknown', 'info'),
            ('blind-org', 'org-rules-unknown', 'info'),
        })

    def test_failed_inventory_preserves_previous_snapshot(self):
        self.cli('scan')
        self.repos = []
        self.cli('scan', status=2)
        self.assertEqual(json.loads(self.cli('posture', 'team/project', '--json'))['snapshot'], 1)
