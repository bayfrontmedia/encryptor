# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

- `Added` for new features.
- `Changed` for changes in existing functionality.
- `Deprecated` for soon-to-be removed features.
- `Removed` for now removed features.
- `Fixed` for any bug fixes.
- `Security` in case of vulnerabilities

## [2.1.0] - 2026.12.09

### Added

- Added PHPUnit tests, PHPStan analysis and a GitHub Actions workflow.
- Tested up to PHP v8.5.

### Changed

- The list of valid cipher methods is cached instead of being rebuilt for every new instance.
- Initialization Vectors are created using `random_bytes()`.

### Fixed

- `decrypt` and `decryptString` throw a `DecryptException` instead of a `TypeError` when the data contains
an `iv`, `value` or `hash` which is not a string.
- `encrypt` and `encryptString` throw an `EncryptException` instead of a `ValueError` when using a cipher method
which does not use an Initialization Vector (such as ECB modes).
- `encrypt` and `encryptString` throw an `EncryptException` without a PHP warning when using an authenticated (AEAD)
cipher method, which is not supported.
- `encrypt` and `encryptString` throw an `EncryptException` instead of an `Exception`
if a random Initialization Vector cannot be created.

### Security

- The encryption key is marked as a sensitive parameter, so it is redacted from stack traces in PHP 8.2+.
- The encryption key is excluded from `var_dump()` and `print_r()` output.

## [2.0.1] - 2024.12.23

### Added

- Tested up to PHP v8.4.
- Updated GitHub issue templates.

## [2.0.0] - 2023.01.26

### Added

- Added support for PHP 8.

## [1.0.1] - 2020.11.15

### Fixed

- Fixed bug in `Encryptor` class constructor where `openssl_get_cipher_methods` returns lowercase methods

## [1.0.0] - 2020.08.28

### Added

- Initial release.