<!--
SPDX-FileCopyrightText: 2026 Tolga Dalman
SPDX-FileContributor: Tolga Dalman

SPDX-License-Identifier: MIT
-->

# SBOM channels

## Operations

* [SPEC-6301] A channel of the type `sbom` shall contain the SBOMs of package
  versions. A remote service of a type that does not support SBOM channels,
  e.g., `artifactory`, shall be an error.
  ([REQ-0613](../../requirements/06-deployment/0600-deployment.md))
* [SPEC-6302] `rbbuild --publish` shall upload the SBOM of the package to an
  SBOM channel, but no other component and no manifest. An SBOM channel shall
  not determine or change the version of the package.
  ([REQ-0613](../../requirements/06-deployment/0600-deployment.md))
* [SPEC-6303] `rbbuild --publish` shall publish to SBOM channels after the
  repository channels and package indexes, and before the install channels.
  Before any channel is changed, it shall check that the services of the SBOM
  channels are reachable and accept the credentials.
  ([REQ-0613](../../requirements/06-deployment/0600-deployment.md))
* [SPEC-6304] `rbbuild --upload <channel>:<package>-<version> <files>` shall
  upload SBOMs that are not created by rbbuild, e.g., of a supplier, without
  changing them. The service shall decide which formats and how many files for
  a version it accepts.
  ([REQ-0613](../../requirements/06-deployment/0600-deployment.md))
* [SPEC-6305] `rbbuild --publish` and `rbbuild --upload` shall replace the SBOM
  of a version that exists in an SBOM channel if the channel has the permission
  `overwrite` or `delete`, else be an error. `promote` shall skip such a version,
  like in other channels ([SPEC-6201](../62-promote/6200-promote.md)).
  ([REQ-0613](../../requirements/06-deployment/0600-deployment.md))
* [SPEC-6306] `promote` shall upload the SBOM of a package from a repository
  channel to an SBOM channel, without its dependencies, which the SBOM already
  contains. From an SBOM channel, it shall only promote into other SBOM
  channels. ([REQ-0613](../../requirements/06-deployment/0600-deployment.md))
* [SPEC-6307] `pkq -l` shall list the packages of an SBOM channel, the versions
  of a package, and the details of a version, e.g., its address in the REST API
  of the service and the time of the last upload.
  ([REQ-0613](../../requirements/06-deployment/0600-deployment.md))
* [SPEC-6308] An entry of `deps` with an SBOM channel as prefix, e.g.,
  `<channel>:<package>-<version>`, shall download the SBOM into the staging
  folder. It shall be downloaded again in each run, since it can be replaced,
  and have `traverse=0` by default. Entries without this prefix shall never be
  searched in an SBOM channel.
  ([REQ-0613](../../requirements/06-deployment/0600-deployment.md))
* [SPEC-6309] `rbbuild --delete` shall remove a version from an SBOM channel
  with the permission `delete`, so that it is no longer monitored.
  ([REQ-0613](../../requirements/06-deployment/0600-deployment.md))

## Dependency-Track

* [SPEC-6310] Dependency-Track 5 shall store an SBOM as the project `<package>`
  in the version `<version>`, or `<version>-<toolchain>` for a package with a
  toolchain. A project that does not exist shall be created. Several files for
  one version, and a file that is no CycloneDX SBOM, e.g., SPDX, shall be an
  error before anything is uploaded.
  ([REQ-0613](../../requirements/06-deployment/0600-deployment.md))
* [SPEC-6311] An upload to Dependency-Track shall only succeed if it has
  processed the SBOM. If it reports a failure, or has not finished after 10
  minutes, it shall be an error. The error shall contain the reason for a
  refused SBOM.
  ([REQ-0613](../../requirements/06-deployment/0600-deployment.md))
* [SPEC-6312] An SBOM downloaded from Dependency-Track shall be the inventory
  that it exports as CycloneDX JSON. It is created from its database, and not
  identical with the uploaded file.
  ([REQ-0613](../../requirements/06-deployment/0600-deployment.md))
* [SPEC-6313] `rbbuild --delete` shall delete the project of the version in
  Dependency-Track, with its history and assessments.
  ([REQ-0613](../../requirements/06-deployment/0600-deployment.md))
* [SPEC-6314] The credentials of a service of the type `dependency-track` shall
  be an API key, which shall only be sent in a header. A missing API key shall
  be an error. If an operation needs a permission that the API key does not
  have, the error shall name the permission.
  ([REQ-0613](../../requirements/06-deployment/0600-deployment.md),
  [REQ-0005](../../requirements/0000-general.md))
