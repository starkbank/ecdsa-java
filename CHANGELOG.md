# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to the following versioning pattern:

Given a version number MAJOR.MINOR.PATCH, increment:

- MAJOR version when **breaking changes** are introduced;
- MINOR version when **backwards compatible changes** are introduced;
- PATCH version when backwards compatible bug **fixes** are implemented.


## [Unreleased]

## [3.0.0] - 2026-12-09
### Added
- secp384r1 (P-384) curve, signing and verifying with SHA-384 by default

### Changed
- A secp384r1 curve registered by the caller now signs and verifies with SHA-384 when no hash is given; pass SHA-256 explicitly to keep the previous default

### Fixed
- Compilation on Java 8 (`BigInteger.TWO` is Java 9+)

## [2.0.0] - 2026-04-30
### Fixed
- Package setup
- groupId in pom.xml
### Changed
- Security changes

## [1.0.2] - 2021-11-09
### Fixed
- point at infinity verification in signature and public key

## [1.0.1] - 2021-11-04
### Fixed
- Signature r and s range check

## [1.0.0] - 2020-04-22
### Added
- first official version
