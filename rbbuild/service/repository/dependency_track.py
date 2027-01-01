# SPDX-FileCopyrightText: 2026 Tolga Dalman
# SPDX-FileContributor: Tolga Dalman
#
# SPDX-License-Identifier: MIT

import json
import time
import uuid

from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, List

import requests

from rbbuild.core.channel import Channel
from rbbuild.core.runtime_settings import OperationMode
from rbbuild.core.temp_folder import TempFolder
from rbbuild.core.toolchain import Toolchain
from rbbuild.package.component import Component
from rbbuild.package.manifest import Manifest
from rbbuild.package.package import Package
from rbbuild.service.remote_service import AuthMethod

from .repository import Repository


_REQUEST_TIMEOUT = 60       # seconds
_PROCESSING_TIMEOUT = 600   # seconds
_POLL_INTERVAL = 2          # seconds
_PAGE_SIZE = 100


def _reason(response: requests.Response) -> str:
    try:
        problem = response.json()
    except ValueError:
        problem = None
    if not isinstance(problem, dict):
        return response.text.strip() or f'HTTP status {response.status_code}'
    texts = [problem.get('detail') or problem.get('title') or '',
             *(str(error) for error in problem.get('errors') or [])]
    return '\n'.join(text for text in texts if text)


def _is_cyclonedx(data: bytes) -> bool:
    try:
        sbom = json.loads(data)
    except ValueError:
        return False
    return isinstance(sbom, dict) and sbom.get('bomFormat') == 'CycloneDX'


# Dependency-Track 5. An SBOM is a project: <name> in <version>[-<toolchain>].
class DependencyTrack(Repository):
    supports_sbom_channels = True
    display_name = 'Dependency-Track'


    def __init__(
        self,
        channel: Channel,
        url: str,
        auth_method: AuthMethod,
        user: str,
        credentials: str,
        truststore: bool,
        cache,
        op_mode: OperationMode,
        manifest: Manifest,
        temp_folder: TempFolder,
        toolchains: dict,
    ):
        # The API key has a header of its own
        super().__init__(cache=cache, channel=channel, manifest=manifest, url=url,
                         auth_method=AuthMethod.NONE, user=user,
                         credentials=credentials, truststore=truststore)
        section = f'[profile.services.{channel.remote_service}]'
        if not channel.is_sbom:
            raise SyntaxError(f'{section}: channel {channel.name} needs the type sbom')
        if not url:
            raise SyntaxError(f'{section}: url is required')
        self.api_key = credentials
        self.op_mode = op_mode
        self.temp_folder = temp_folder
        self.api_url = f'{url.rstrip("/")}/api/v1'
        self.toolchains = list(toolchains or {})


    # permission: what the API key needs for the request
    def _request(self, method: str, path: str, permission: str = None, **kwargs) -> requests.Response:
        if not self.api_key:
            raise PermissionError(
                f'Service {self.channel.remote_service}: the API key is missing. Set it with '
                f'rbbconf -s service.{self.channel.remote_service}.credentials=<API key>')
        try:
            response = self.session.request(
                method, f'{self.api_url}/{path}',
                headers={'X-Api-Key': self.api_key}, timeout=_REQUEST_TIMEOUT, **kwargs)
        except requests.RequestException as error:
            raise ConnectionError(f'Channel {self.channel.name}: {error}') from error
        if response.ok:
            return response
        reason = _reason(response)
        if response.status_code == 401:
            raise PermissionError(f'Channel {self.channel.name}: the API key is not accepted')
        if response.status_code == 403:
            raise PermissionError(
                f'Channel {self.channel.name}: {reason}. The API key needs the permission '
                f'{permission} and access to the project')
        raise RuntimeError(f'Channel {self.channel.name}: {reason}')


    # Every valid API key may ask for the state of a token. Other requests need
    # a permission, or refuse the keys of service accounts.
    def check(self):
        self._request('GET', f'event/token/{uuid.uuid4()}')


    def _projects(self, name: str = None) -> Iterator[dict]:
        page, count = 1, 0
        while True:
            params = {'pageNumber': page, 'pageSize': _PAGE_SIZE}
            if name:
                params['name'] = name
            response = self._request('GET', 'project', 'VIEW_PORTFOLIO', params=params)
            projects = response.json()
            yield from (p for p in projects if name in (None, p['name']))
            count += len(projects)
            if not projects or count >= int(response.headers.get('X-Total-Count', 0)):
                return
            page += 1


    # Dependency-Track creates a project before it checks the SBOM, and keeps
    # it without SBOM if the check fails
    def _projects_with_sbom(self, name: str = None) -> Iterator[dict]:
        return (p for p in self._projects(name) if p.get('lastBomImport'))


    # Splits the version of a project into version and toolchain
    def _split_version(self, project: dict) -> tuple:
        version = project.get('version') or ''
        for tcid in self.toolchains:
            if version.endswith(f'-{tcid}'):
                return version.removesuffix(f'-{tcid}'), tcid
        return version, None


    def _project(self, pkg: Package) -> dict:
        version = self._project_version(pkg)
        return next((p for p in self._projects_with_sbom(pkg.name)
                     if p.get('version') == version), None)


    def _project_version(self, pkg: Package) -> str:
        return f'{pkg.version}-{pkg.toolchain}' if _has_toolchain(pkg.toolchain) else pkg.version


    @property
    def tmpdir(self) -> Path:
        return self.temp_folder.path


    def list_package_names(self, pattern: str = None) -> Iterator[str]:
        yield from sorted({project['name'] for project in self._projects_with_sbom()})


    def get_versions(self, name: str) -> List[str]:
        return [self._split_version(project)[0]
                for project in self._projects_with_sbom(name)]


    # Projects have no manifest: the names tell which versions exist
    def list_manifest_names(self, name: str, version: str) -> List[str]:
        return [f'{name}-{project["version"]}-manifest.json'
                for project in self._projects_with_sbom(name)
                if self._split_version(project)[0] == version]


    def find_package(self, pkg: Package) -> Package:
        project = None if self.offline is True else self._project(pkg)
        if not project:
            return None
        found = Package(name=pkg.name, version=pkg.version)
        found.components = [Component(
            name='sbom', suffix='json',
            filename=f'{pkg.name}-{project["version"]}-sbom.cdx.json')]
        found.url = f'{self.api_url}/project/{project["uuid"]}'
        uploaded = datetime.fromtimestamp(project['lastBomImport'] / 1000, timezone.utc)
        found.details['uploaded'] = f'{uploaded:%Y-%m-%d %H:%M} UTC'
        return found


    def get_package(self, pkg: Package) -> Path:
        raise LookupError(f'{pkg} has no manifest in {self.channel.name}')


    def get_component(self, pkg: Package, component: Component) -> Path:
        project = self._project(pkg)
        if not project:
            raise LookupError(f'{pkg} not found in {self.channel.name}')
        response = self._request(
            'GET', f'bom/cyclonedx/project/{project["uuid"]}', 'VIEW_PORTFOLIO',
            params={'format': 'json', 'variant': 'inventory', 'version': '1.6'})
        localfile = self.tmpdir / component.filename
        localfile.write_bytes(response.content)
        return localfile


    def resource_url(self, pkg: Package) -> str:
        return self.api_url


    # Deletes the version for all toolchains, like other repositories
    def delete(self, name: str, version: str) -> bool:
        projects = [p for p in self._projects(name) if self._split_version(p)[0] == version]
        for project in projects:
            self._request('DELETE', f'project/{project["uuid"]}', 'PORTFOLIO_MANAGEMENT_DELETE')
        return bool(projects)


    def upload_sboms(self, pkg: Package, components: List[Component]) -> Iterator[Component]:
        if len(components) != 1:
            raise SyntaxError(f'Channel {self.channel.name}: Dependency-Track has one SBOM per '
                              f'version ({len(components)} files were given)')
        self.upload_component(pkg.name, self._project_version(pkg), components[0])
        yield components[0]


    def upload_component(self, name: str, version: str, component: Component):
        data = Path(component.localpath).read_bytes()
        if not _is_cyclonedx(data):
            raise SyntaxError(f'{component.localpath} is no SBOM in the format CycloneDX JSON')
        response = self._request(
            'POST', 'bom', 'BOM_UPLOAD and, for a new project, PROJECT_CREATION_UPLOAD',
            data={'projectName': name, 'projectVersion': version, 'autoCreate': 'true'},
            files={'bom': (component.filename, data, 'application/json')})
        self._wait(response.json()['token'], f'{name}-{version}')


    # Dependency-Track accepts an SBOM before it processes it
    def _wait(self, token: str, label: str):
        end = time.monotonic() + _PROCESSING_TIMEOUT
        while time.monotonic() < end:
            state = self._request('GET', f'event/token/{token}').json()
            if state.get('processing') is not True:
                if state.get('status') == 'FAILED':
                    raise RuntimeError(f'Channel {self.channel.name}: Dependency-Track could not '
                                       f'process the SBOM of {label}, see its log')
                return
            time.sleep(_POLL_INTERVAL)
        raise TimeoutError(f'Channel {self.channel.name}: Dependency-Track has not processed the '
                           f'SBOM of {label} within {_PROCESSING_TIMEOUT // 60} minutes')


def _has_toolchain(toolchain: Toolchain) -> bool:
    return bool(toolchain) and not toolchain.is_any
