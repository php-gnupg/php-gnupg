# News

List of all features for the release

## 2.0.0
- Convert all functions to use objects and drop resource
- Removed compatibility with PHP 7.1 and older.
- Removed compatibility with gpgme 1.9 and older.
- Added PIE support
- Added `pubkey_algo_name` and `pubkey_algo_string` fields to subkeys in `gnupg_keyinfo` result
- Added options parameter to `gnupg_keylistiterator` constructor to set `home_dir` and `file_name`
- Added parameter and return types for all functions and methods using stubs
- Added `PK_KYBER`, `PK_DLTHM`, `PK_MLKEM` and `PK_MLDSA` constants for post-quantum algorithms
- Added `keyid`, `sig_class`, `status` and `signatures` fields to signers in `gnupg_listsignatures` result
- Added `considered`, `nouserid`, `newrevocations`, `secretread`, `notimported` and `imports` fields to `gnupg_import` result
- Disallowed cloning of gnupg and gnupg_keylistiterator objects
- Added wiping of stored passphrases before they are freed
- Made gnupg and gnupg_keylistiterator classes final, not serializable and without dynamic properties
- Fixed build with PHP 8.6
- Fixed use after free of passphrase in `gnupg_addsignkey` and `gnupg_adddecryptkey`
- Fixed invalid memory access in `gnupg_verify` if signed text is not a string
- Fixed crashes in `gnupg_keylistiterator` if the iterator is not valid
- Fixed stale error message hiding errors of sign and decrypt operations
- Fixed `gnupg_seterrormode` and `gnupg_setsignmode` to return false for invalid mode
- Fixed use after free in `gnupg_verify` and `gnupg_decryptverify` if plaintext holds an object that changes it in destructor
- Fixed `gnupg_verify` and `gnupg_decryptverify` to check type of typed property referenced by plaintext
- Fixed use after free if error handler uses gnupg object when passphrase callback error is reported
- Fixed use of uninitialized context if gpgme context creation fails by throwing exception in `gnupg_init` and constructor
- Fixed `gnupg_listsignatures` to return the newest good signature of each signer instead of the last listed one
- Fixed NULL pointer dereference in `gnupg_gettrustlist` for trust items without name
- Fixed `gnupg_gettrustlist` to return false instead of incomplete result if the listing fails
- Fixed `gnupg_keyinfo` to return false instead of incomplete result if the listing fails
- Fixed `gnupg_geterror` returning error message of previous failed call after successful call
- Fixed passphrase with trailing new line being used as passphrase of the next key
- Fixed passphrase callback failure on interrupted or partial write
- Fixed `gnupg_addsignkey` and `gnupg_adddecryptkey` to fail if passphrase contains null byte instead of truncating it
- Fixed `gnupg_getprotocol` function to require gnupg object argument
- Fixed `gnupg_import` to fail only if no key is imported instead of if the import of the first key fails
- Fixed `gnupg_import` to report an error if no key is imported
- Fixed GH-62: Sign clear tests fail due to missing new line

## 1.5.4
- Fixed GH-57: PHP 8.5 build failure due to usage of removed zend_exception_get_default()
- Fixed GH-59: Failure to build with gpgme >= 2.0.0 due to romoved trustlist

## 1.5.3
- Fixed GH-32: Decryption of message encrypted with multiple keys

## 1.5.2
- Fixed GH-37: `gnupg_decrypt()` returns false when decrypting an encrypted empty string
- Fixed GH-46: `gnupg_decrypt()` segfaults when password callback user ID hint is not supplied
- Fixed 1.5.0 regressition - the deletekey `allow_secret` made optional again

## 1.5.1
- Fixed compilation with PHP 8.1
- Fixed build with gpgme 1.4

## 1.5.0
- Support for PHP 8
- Support for GnuPG 2.1+
- Added argument info for all functions and methods (reflection support)
- Added new function `gnupg_getengineinfo`
- Added new function `gnupg_geterrorinfo`
- Added init array argument for setting home dir and gpg binary file name
- Added additional fields to `gnupg_keyinfo` returned array
- Added parameter to `gnupg_keyinfo` to use `secret_only`
- Fixed `gnupg_deletekey` to use boolean for `allow_secret` parameter
