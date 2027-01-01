# SPDX-FileCopyrightText: 2026 Tolga Dalman
# SPDX-FileContributor: Tolga Dalman
#
# SPDX-License-Identifier: MIT

# Channels that contain SBOMs, with a fake of Dependency-Track

import email
import json
import os
import re
import subprocess
import sys
import time
import uuid

from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import pytest
import requests
import requests_mock as requests_mock_lib


pytestmark = pytest.mark.skipif(
    sys.platform == 'win32',
    reason='install channels of local file services need a POSIX shell',
)

_PROFILE = '''
[settings]
channel = 'dev'

[profile.supplier]
name = 'Example'

[profile.services.store]
type        = 'local_file_service'
auth-method = 'none'
url         = 'file:{root}/store'

[profile.services.host]
type        = 'local_file_service'
auth-method = 'none'
url         = 'file:{root}/host'

[profile.services.track]
type = 'dependency-track'
url  = 'https://track.example.com/'

[profile.services.other]
type = 'dependency-track'
url  = 'https://other.example.com/'

[profile.channels.dev]
type           = 'rbbuild'
remote-service = 'store'
repository     = 'dev'

[profile.channels.rel]
type           = 'rbbuild'
remote-service = 'store'
repository     = 'rel'
publish-also   = ['web', 'monitoring']

[profile.channels.mirror]
type           = 'rbbuild'
remote-service = 'store'
repository     = 'mirror'
redirect-repos = ['monitoring']

[profile.channels.web]
type       = 'install'
host       = 'host'
method     = 'archive'
repository = 'www'

[profile.channels.monitoring]
type           = 'sbom'
remote-service = 'track'

[profile.channels.second]
type           = 'sbom'
remote-service = 'other'

[profile.channels.upload-only]
type           = 'sbom'
remote-service = 'track'
permissions    = 'upload'

[profile.channels.no-delete]
type           = 'sbom'
remote-service = 'track'
permissions    = 'overwrite'

[profile.channels.wrong]
type           = 'sbom'
remote-service = 'store'
repository     = 'wrong'
'''

_PROJECT = '''
[project]
name    = '{name}'
version = '1.2'

[packaging.html]
type  = 'archive'
files = ['{name}/index.html']

[dependencies]
deps = [{deps}]
'''

_API = 'https://track.example.com/api/v1'
_KEY = 'odt_secret'


# An SBOM of a supplier
def _sbom(component: str) -> str:
    return json.dumps({
        'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
        'components': [{'type': 'library', 'name': component,
                        'version': '1.0'}]})


# Dependency-Track 5.2 with the parts of its REST API that rbbuild needs
class Track:
    def __init__(self, mock, host: str):
        self.host = host
        self.projects = {}       # (name, version) -> project with its SBOM
        self.uploads = []        # form fields of each upload
        self.states = ['COMPLETED']
        self.refusal = None      # answer to uploads
        self.forbidden = set()   # names of projects without access
        self.permissions = {
            'BOM_UPLOAD', 'PROJECT_CREATION_UPLOAD', 'VIEW_PORTFOLIO',
            'PORTFOLIO_MANAGEMENT_DELETE'}
        self.mock = mock
        for method, path, permission, answer in (
            ('POST', r'bom', 'BOM_UPLOAD', self._upload),
            ('GET', r'event/token/[\w-]+', None, self._state),
            ('GET', r'project', 'VIEW_PORTFOLIO', self._list),
            ('GET', r'project/lookup', 'VIEW_PORTFOLIO', self._lookup),
            ('GET', r'bom/cyclonedx/project/[\w-]+', 'VIEW_PORTFOLIO',
             self._export),
            ('DELETE', r'project/[\w-]+', 'PORTFOLIO_MANAGEMENT_DELETE',
             self._delete),
        ):
            mock.register_uri(
                method, re.compile(rf'https://{host}/api/v1/{path}(\?.*)?$'),
                json=self._checked(permission, answer))


    @property
    def requests(self) -> list:
        return [r for r in self.mock.request_history if r.hostname == self.host]


    # Adds the project of a version
    def add(self, name: str, version: str, sbom: str = None):
        self.projects[name, version] = {
            'uuid': str(uuid.uuid4()), 'name': name, 'version': version,
            'active': True, 'lastBomImport': 1798800000000,
            'bom': sbom or _sbom('zlib')}


    def _checked(self, permission, answer):
        def callback(request, context):
            if request.headers.get('X-Api-Key') != _KEY:
                context.status_code = 401
                return None
            if permission and permission not in self.permissions:
                context.status_code = 403
                return None
            return answer(request, context)
        return callback


    def _forbid(self, name: str, context) -> dict:
        if name not in self.forbidden:
            return None
        context.status_code = 403
        return {'status': 403, 'title': 'Project access denied',
                'detail': 'Access to the requested project is forbidden'}


    # The project is created before the SBOM is checked
    def _upload(self, request, context):
        head = f'Content-Type: {request.headers["Content-Type"]}\r\n\r\n'
        form = email.message_from_bytes(head.encode() + request.body)
        fields = {
            part.get_param('name', header='content-disposition'):
            part.get_payload(decode=True).decode()
            for part in form.get_payload()}
        key = fields['projectName'], fields['projectVersion']
        if error := self._forbid(key[0], context):
            return error
        if key not in self.projects and fields.get('autoCreate') != 'true':
            context.status_code = 404
            return None
        if self.refusal:
            if key not in self.projects:
                self.add(*key)
                del self.projects[key]['lastBomImport']
            context.status_code = 400
            return self.refusal
        self.uploads.append(fields)
        self.add(*key, fields['bom'])
        return {'token': str(uuid.uuid4())}


    # The last state is repeated. An unknown token has no state.
    def _state(self, request, context):
        if not self.uploads:
            return {'processing': False}
        state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        return {'processing': state in ('PENDING', 'RUNNING'), 'status': state}


    def _project(self, project: dict) -> dict:
        return {k: v for k, v in project.items() if k != 'bom'}


    def _query(self, request) -> dict:
        return dict(parse_qsl(urlsplit(request.url).query))


    # At most 100 projects per page
    def _list(self, request, context):
        query = self._query(request)
        name = query.get('name')
        found = [self._project(p) for (pname, _), p in self.projects.items()
                 if name in (None, pname) and pname not in self.forbidden]
        size = int(query.get('pageSize', 100))
        page = int(query.get('pageNumber', 1))
        context.headers['X-Total-Count'] = str(len(found))
        return found[(page - 1) * size:page * size]


    def _lookup(self, request, context):
        query = self._query(request)
        key = query['name'], query['version']
        if error := self._forbid(key[0], context):
            return error
        if key not in self.projects:
            context.status_code = 404
            return None
        return self._project(self.projects[key])


    def _by_uuid(self, request):
        ident = request.path.rsplit('/', 1)[1]
        return next(key for key, p in self.projects.items() if p['uuid'] == ident)


    def _export(self, request, context):
        sbom = json.loads(self.projects[self._by_uuid(request)]['bom'])
        return {**sbom, 'serialNumber': f'urn:uuid:{uuid.uuid4()}'}


    def _delete(self, request, context):
        del self.projects[self._by_uuid(request)]
        context.status_code = 204


class Site:
    def __init__(self, root: Path, rbbuild, track: Track, other: Track):
        self.root = root
        self.rbbuild = rbbuild
        self.track = track
        self.other = other


    def configure(self, name: str = 'site', deps=()):
        workdir = self.rbbuild.workdir
        entries = ', '.join(f"'{entry}'" for entry in deps)
        (workdir / 'rbbuild.toml').write_text(
            _PROJECT.format(name=name, deps=entries))
        (workdir / name).mkdir(exist_ok=True)
        (workdir / name / 'index.html').write_text(f'<h1>{name}</h1>')


    # Returns the version of the published package
    def publish(self, channel: str, *options, name: str = 'site', deps=()) -> str:
        self.configure(name, deps)
        install = ['-FI'] if deps else []
        self.rbbuild.run([*install, '-sbp', '--publish', '-C', channel, *options])
        manifests = (self.rbbuild.workdir / 'obj').glob(f'*/{name}-*-manifest.json')
        # A version conflict while publishing adds a second manifest
        manifest = max(manifests, key=lambda m: m.stat().st_mtime_ns)
        return json.loads(manifest.read_text())['package']['version_string']


    # Writes files of a supplier and uploads them
    def upload(self, package: str, **files):
        names = []
        for name, content in files.items():
            (self.rbbuild.workdir / f'{name}.json').write_text(content)
            names.append(f'{name}.json')
        self.rbbuild.run(['--upload', package, *names])


    def versions(self, repository: str) -> list:
        folder = self.root / 'store/store' / repository / 'site'
        return sorted(v.name for v in folder.iterdir()) if folder.exists() else []


    # Names of the components of the SBOMs in the staging folder
    def staged_components(self) -> set:
        names = set()
        for path in (self.rbbuild.workdir / 'staging').rglob('*.json'):
            data = json.loads(path.read_text())
            if data.get('bomFormat') == 'CycloneDX':
                names |= {c['name'] for c in data.get('components', [])}
        return names


    @property
    def is_installed(self) -> bool:
        return (self.root / 'host/host/www').exists()


@pytest.fixture
def site(tmp_path, user_home_empty, rbbuild_empty, monkeypatch, requests_mock):
    root = tmp_path / 'channels'
    root.mkdir()
    profile = user_home_empty / '.config/rbbuild/profiles/test/test.toml'
    profile.parent.mkdir(parents=True)
    profile.write_text(_PROFILE.replace('{root}', str(root)))
    toolchain = profile.parent / 'toolchains/linux-native.toml'
    toolchain.parent.mkdir()
    toolchain.write_text('[toolchain]\nnative = true\n')
    (user_home_empty / '.config/rbbuild/rbbuild.toml').write_text(
        "[settings]\nprofile = 'test'\n")
    for variable in ('BRANCH_NAME', 'RBB_CHANNEL'):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setenv('RBB_CREDENTIALS', f'track:{_KEY};other:{_KEY}')
    site = Site(root, rbbuild_empty,
                Track(requests_mock, 'track.example.com'),
                Track(requests_mock, 'other.example.com'))
    site.configure()
    yield site


# The clock only advances when rbbuild sleeps
@pytest.fixture
def clock(monkeypatch):
    now = [time.monotonic()]
    start = now[0]
    monkeypatch.setattr(time, 'monotonic', lambda: now[0])
    monkeypatch.setattr(time, 'sleep', lambda s: now.__setitem__(0, now[0] + s))
    return lambda: now[0] - start


# --publish


@pytest.mark.trace('SPEC-6001', 'SPEC-6002', 'SPEC-6301', 'SPEC-6302',
                   'SPEC-6310')
def test_publish(site):
    version = site.publish('monitoring')

    assert list(site.track.projects) == [('site', version)]
    assert len(site.track.uploads) == 1
    sbom = json.loads(site.track.uploads[0]['bom'])
    assert sbom['bomFormat'] == 'CycloneDX'
    assert sbom['metadata']['component']['version'] == version


@pytest.mark.trace('SPEC-6310')
def test_publish_with_toolchain(site):
    version = site.publish('monitoring', '-t', 'linux-native')
    assert list(site.track.projects) == [('site', f'{version}-linux-native')]


@pytest.mark.trace('SPEC-6301')
def test_service_without_sbom_channels(site):
    with pytest.raises(SyntaxError, match='wrong.*local_file_service'):
        site.publish('rel,wrong')
    assert site.versions('rel') == []


# The repository channel increments the version (SPEC-6008)
@pytest.mark.trace('SPEC-6302')
def test_version_of_repository(site):
    site.publish('rel')
    version = site.publish('rel')
    assert version in site.versions('rel') and len(site.versions('rel')) == 2
    assert ('site', version) in site.track.projects
    sbom = json.loads(site.track.uploads[-1]['bom'])
    assert sbom['metadata']['component']['version'] == version


@pytest.mark.trace('SPEC-6303')
def test_publish_order(site):
    site.track.states = ['FAILED']
    with pytest.raises(Exception, match='monitoring'):
        site.publish('rel')
    assert len(site.versions('rel')) == 1
    assert not site.is_installed

    site.track.states = ['COMPLETED']
    site.publish('rel')
    assert site.is_installed


@pytest.mark.trace('SPEC-6303')
@pytest.mark.parametrize('answer, message', [
    ({'exc': requests.exceptions.ConnectionError('refused')}, 'monitoring'),
    ({'status_code': 401}, 'monitoring.*API key'),
])
def test_check_service_first(site, answer, message):
    site.track.mock.register_uri(
        requests_mock_lib.ANY, re.compile('https://track.example.com/'), **answer)
    with pytest.raises(Exception, match=message):
        site.publish('rel')
    assert site.versions('rel') == []
    assert site.track.uploads == []


@pytest.mark.trace('SPEC-6305')
def test_publish_existing_version(site):
    version = site.publish('monitoring')
    for channel in ('monitoring', 'no-delete'):
        site.rbbuild.run(['--publish', '-C', channel])
    with pytest.raises(Exception, match=f'upload-only.*{re.escape(version)}'):
        site.rbbuild.run(['--publish', '-C', 'upload-only'])
    assert len(site.track.uploads) == 3
    assert list(site.track.projects) == [('site', version)]


@pytest.mark.trace('SPEC-6016')
def test_publish_dry_run(site):
    site.publish('monitoring', '-n')
    assert site.track.uploads == []
    assert 'monitoring (dry run)' in site.rbbuild.read_console()


@pytest.mark.trace('SPEC-0018')
def test_publish_offline(site):
    with pytest.raises(ConnectionError, match='monitoring cannot be changed with --offline'):
        site.publish('monitoring', '--offline')
    assert site.track.requests == []


# Processing by Dependency-Track


@pytest.mark.trace('SPEC-6311')
def test_wait_for_processing(site, clock):
    site.track.states = ['PENDING', 'RUNNING', 'COMPLETED']
    site.publish('monitoring')
    assert site.track.states == ['COMPLETED']
    assert 0 < clock() < 600


@pytest.mark.trace('SPEC-6311')
def test_processing_does_not_finish(site, clock):
    site.track.states = ['RUNNING']
    with pytest.raises(TimeoutError, match='monitoring'):
        site.publish('monitoring')
    assert 590 <= clock() <= 660


@pytest.mark.trace('SPEC-6311')
def test_refused_sbom(site):
    site.track.refusal = {
        'status': 400, 'title': 'The uploaded BOM is invalid',
        'detail': 'Schema validation failed',
        'errors': ['$.components[0].type: is missing']}
    with pytest.raises(Exception, match=r'Schema validation failed[\s\S]*is missing'):
        site.publish('monitoring')


# --upload


@pytest.mark.trace('SPEC-6304')
def test_upload_sbom_of_supplier(site):
    content = _sbom('openssl')
    site.upload('monitoring:lib-1.2', supplier=content)
    assert list(site.track.projects) == [('lib', '1.2')]
    assert site.track.uploads[0]['bom'] == content


@pytest.mark.trace('SPEC-6310')
@pytest.mark.parametrize('files, message', [
    ({'a': _sbom('a'), 'b': _sbom('b')}, 'one SBOM'),
    ({'a': '{"spdxVersion": "SPDX-2.3"}'}, 'a.json.*CycloneDX'),
    ({'a': 'no JSON'}, 'a.json.*CycloneDX'),
])
def test_upload_refused_files(site, files, message):
    with pytest.raises(Exception, match=message):
        site.upload('monitoring:lib-1.2', **files)
    assert site.track.uploads == []


@pytest.mark.trace('SPEC-6305')
def test_upload_existing_version(site):
    site.upload('upload-only:lib-1.2', supplier=_sbom('a'))
    with pytest.raises(Exception, match=r'upload-only.*1\.2'):
        site.upload('upload-only:lib-1.2', supplier=_sbom('b'))
    site.upload('no-delete:lib-1.2', supplier=_sbom('c'))
    assert json.loads(site.track.projects['lib', '1.2']['bom'])['components'][0]['name'] == 'c'


# promote


@pytest.mark.trace('SPEC-6306')
def test_promote_from_repository(site, promote_empty):
    lib = site.publish('dev', name='lib')
    version = site.publish('dev', deps=[f'lib-{lib}'])
    promote_empty.run(['-m', 'dev:monitoring', f'dev:site-{version}'])

    assert list(site.track.projects) == [('site', version)]
    sbom = json.loads(site.track.uploads[0]['bom'])
    assert [c['name'] for c in sbom['components']] == ['lib']


@pytest.mark.trace('SPEC-6306')
def test_promote_from_sbom_channel(site, promote_empty):
    site.track.add('lib', '1.2', _sbom('openssl'))
    promote_empty.run(['-m', 'monitoring:second', 'monitoring:lib-1.2'])
    assert list(site.other.projects) == [('lib', '1.2')]
    assert 'openssl' in site.other.uploads[0]['bom']

    with pytest.raises(RuntimeError, match='monitoring.*SBOM channel'):
        promote_empty.run(['-m', 'monitoring:dev', 'monitoring:lib-1.2'])


@pytest.mark.trace('SPEC-6201', 'SPEC-6305')
def test_promote_existing_version(site, promote_empty):
    version = site.publish('dev')
    site.track.add('site', version, _sbom('old'))
    promote_empty.run(['-m', 'dev:monitoring', f'dev:site-{version}'])
    assert site.track.uploads == []
    assert 'skipped' in promote_empty.read_console()


@pytest.mark.trace('SPEC-6306')
def test_promote_package_without_sbom(site, promote_empty):
    (site.rbbuild.workdir / 'notes.txt').write_text('notes')
    site.rbbuild.run(['--upload', 'dev:notes-1.0', 'notes.txt'])
    with pytest.raises(Exception, match='notes-1.0 contains no SBOM'):
        promote_empty.run(['-m', 'dev:monitoring', 'dev:notes-1.0'])


# pkq


@pytest.mark.trace('SPEC-6307')
def test_list_packages_and_versions(site, pkq_empty):
    for number in range(120):
        site.track.add('lib', f'1.{number}')
    site.track.add('site', '1.2.3.0-linux-native')
    site.track.add('site', '1.2.3.0')
    site.track.add('site', '1.2.4.0')

    pkq_empty.run(['-l', '-C', 'monitoring'])
    lines = pkq_empty.read_console().splitlines()
    assert [line for line in lines if line.startswith('[*]')] == ['[*] lib', '[*] site']

    pkq_empty.run(['-l', 'monitoring:site'])
    lines = pkq_empty.read_console().splitlines()
    assert [line for line in lines if line.startswith('[*]')] == [
        '[*] site-1.2.4.0', '[*] site-1.2.3.0']

    pkq_empty.run(['-l', 'monitoring:lib', '--max-query-items', '500'])
    lines = pkq_empty.read_console().splitlines()
    assert len([line for line in lines if line.startswith('[*]')]) == 120


@pytest.mark.trace('SPEC-6307')
def test_details_of_version(site, pkq_empty):
    site.track.add('lib', '1.2')
    ident = site.track.projects['lib', '1.2']['uuid']
    pkq_empty.run(['-l', 'monitoring:lib-1.2'])
    console = pkq_empty.read_console()
    assert 'lib-1.2' in console
    assert 'monitoring' in console
    assert f'{_API}/project/{ident}' in console
    assert '2027-01-01' in console


@pytest.mark.trace('SPEC-6307')
def test_sbom_channel_has_no_packages(site, pkq_empty):
    with pytest.raises(SyntaxError, match='monitoring is an SBOM channel'):
        pkq_empty.run(['-C', 'monitoring', '--tree', 'site-1.2'])


# Dependencies


@pytest.mark.trace('SPEC-6308', 'SPEC-6312')
def test_download(site):
    site.track.add('lib', '1.2', _sbom('openssl'))
    site.configure(deps=['monitoring:lib-1.2'])
    site.rbbuild.run(['-FI'])
    assert site.staged_components() == {'openssl'}

    # The SBOM was replaced
    site.track.add('lib', '1.2', _sbom('zlib'))
    site.rbbuild.run(['-FI'])
    assert site.staged_components() == {'zlib'}


@pytest.mark.trace('SPEC-6308')
def test_download_is_not_passed_on(site):
    site.track.add('lib', '1.2', _sbom('openssl'))
    version = site.publish('dev', deps=['monitoring:lib-1.2'])
    requests_before = len(site.track.requests)
    site.configure('app', [f'site-{version}'])
    site.rbbuild.run(['-cf'])
    site.rbbuild.run(['-FI'])
    assert len(site.track.requests) == requests_before


@pytest.mark.trace('SPEC-6308')
def test_sbom_channel_is_only_read_by_prefix(site):
    site.track.add('lib', '1.2')
    site.configure(deps=['lib-1.2'])
    with pytest.raises(RuntimeError, match='Could not resolve lib-1.2'):
        site.rbbuild.run(['-FI', '-C', 'monitoring'])
    with pytest.raises(SyntaxError, match='mirror.*redirect-repos.*monitoring'):
        site.rbbuild.run(['-FI', '-C', 'mirror'])
    assert site.track.requests == []


# --delete


@pytest.mark.trace('SPEC-6309', 'SPEC-6313')
def test_delete(site):
    site.track.add('lib', '1.2')
    site.track.add('lib', '1.3')
    with pytest.raises(PermissionError, match='no-delete'):
        site.rbbuild.run(['--delete', 'no-delete:lib-1.2'])
    site.rbbuild.run(['-n', '--delete', 'monitoring:lib-1.2'])
    assert len(site.track.projects) == 2

    site.rbbuild.run(['--delete', 'monitoring:lib-1.2'])
    assert list(site.track.projects) == [('lib', '1.3')]


# Dependency-Track keeps the project of a refused SBOM
@pytest.mark.trace('SPEC-6201', 'SPEC-6307', 'SPEC-6311', 'SPEC-6313')
def test_refused_sbom_does_not_exist(site, pkq_empty, promote_empty):
    version = site.publish('dev')
    site.track.refusal = {'status': 400, 'title': 'The uploaded BOM is invalid'}
    promote = ['-m', 'dev:upload-only', f'dev:site-{version}']
    with pytest.raises(Exception, match='The uploaded BOM is invalid'):
        promote_empty.run(promote)
    assert ('site', version) in site.track.projects

    pkq_empty.run(['-l', '-C', 'monitoring'])
    assert 'site' not in pkq_empty.read_console()
    for package in ('site', f'site-{version}'):
        with pytest.raises(Exception, match='could not be processed'):
            pkq_empty.run(['-l', f'monitoring:{package}'])

    site.track.refusal = None
    promote_empty.run(promote)
    assert len(site.track.uploads) == 1
    site.track.projects['site', version].pop('lastBomImport')
    site.rbbuild.run(['--delete', f'monitoring:site-{version}'])
    assert site.track.projects == {}


# API key


@pytest.mark.trace('SPEC-6314')
def test_api_key(site):
    site.publish('monitoring')
    assert site.track.requests
    for request in site.track.requests:
        assert request.headers['X-Api-Key'] == _KEY
        assert _KEY not in request.url
    assert all(_KEY not in str(upload) for upload in site.track.uploads)
    assert _KEY not in site.rbbuild.read_console()


@pytest.mark.trace('SPEC-6314')
def test_missing_api_key(site, monkeypatch):
    monkeypatch.delenv('RBB_CREDENTIALS')
    with pytest.raises(Exception, match='track.*API key'):
        site.publish('rel')
    assert site.versions('rel') == []
    assert site.track.requests == []


@pytest.mark.trace('SPEC-6314')
@pytest.mark.parametrize('permission, args', [
    ('BOM_UPLOAD', ['-sbp', '--publish', '-C', 'monitoring']),
    ('PORTFOLIO_MANAGEMENT_DELETE', ['--delete', 'monitoring:lib-1.2']),
])
def test_missing_permission(site, permission, args):
    site.track.add('lib', '1.2')
    site.track.permissions.remove(permission)
    with pytest.raises(PermissionError, match=permission):
        site.rbbuild.run(args)


# Access to a project is no permission of the API key
@pytest.mark.trace('SPEC-6314')
def test_no_access_to_project(site):
    site.track.forbidden.add('site')
    with pytest.raises(PermissionError, match='Access to the requested project is forbidden'):
        site.publish('monitoring')


# Plugins: a service with SBOM channels, in a process of its own


_PLUGIN = '''
from rbbuild.service.repository.local_file_storage import LocalFileService


class SBOMStore(LocalFileService):
    supports_sbom_channels = True
'''


@pytest.mark.trace('SPEC-6002', 'SPEC-6301', 'SPEC-6302', 'SPEC-6304')
def test_service_of_plugin(site, tmp_path, user_home_empty):
    plugin = tmp_path / 'plugin'
    (plugin / 'myplugin-1.0.dist-info').mkdir(parents=True)
    (plugin / 'myplugin.py').write_text(_PLUGIN)
    (plugin / 'myplugin-1.0.dist-info/METADATA').write_text(
        'Metadata-Version: 2.1\nName: myplugin\nVersion: 1.0\n')
    (plugin / 'myplugin-1.0.dist-info/entry_points.txt').write_text(
        '[rbbuild.repository]\nsbom-store = myplugin:SBOMStore\n')
    profile = user_home_empty / '.config/rbbuild/profiles/test/test.toml'
    profile.write_text(
        profile.read_text()
        + f"\n[profile.services.sboms]\ntype = 'sbom-store'\n"
          f"auth-method = 'none'\nurl = 'file:{site.root}/sboms'\n"
          "\n[profile.channels.internal]\ntype = 'sbom'\n"
          "remote-service = 'sboms'\nrepository = 'internal'\n")
    (site.rbbuild.workdir / 'a.json').write_text(_sbom('a'))
    (site.rbbuild.workdir / 'b.json').write_text('{"spdxVersion": "SPDX-2.3"}')
    path = os.pathsep.join(filter(None, [str(plugin), os.environ.get('PYTHONPATH')]))

    for args in (['-sbp', '--publish', '-C', 'dev,internal'],
                 ['--upload', 'internal:lib-1.2', 'a.json', 'b.json']):
        subprocess.run([sys.executable, '-m', 'rbbuild', '-P', 'test', *args],
                       cwd=site.rbbuild.workdir, check=True,
                       env={**os.environ, 'PYTHONPATH': path})

    version = site.versions('dev')[0]
    folders = {folder.parent.name: [f.name for f in folder.iterdir()]
               for folder in (site.root / 'sboms').rglob('*/*')
               if folder.is_dir() and any(f.is_file() for f in folder.iterdir())}
    assert folders['site'] == [f'site-{version}-sbom.cdx.json']
    assert sorted(folders['lib']) == ['a.json', 'b.json']
