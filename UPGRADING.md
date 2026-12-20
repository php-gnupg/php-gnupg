# PHP GnuPG Upgrading notes

This document lists backward incompatible change in the extension

## 2.0.0
- minimal PHP version bumped to 7.2
- minimal gpgme version bumped to 1.10.0
- gnupg resource has been removed and the object is used instead in all functions
- gnupg and gnupg_keylistiterator objects can no longer be cloned
- gnupg and gnupg_keylistiterator classes are final, cannot be serialized and do not allow dynamic
  properties (dynamic properties are disallowed only on PHP 8.0+)
- gnupg_seterrormode and gnupg_setsignmode return false if the supplied mode is invalid
- gnupg_keylistiterator next and rewind methods no longer return a value and current and key
  methods return null if the iterator is not valid
- gnupg_listsignatures returns the newest good signature of the signer instead of the last one
- gnupg_keyinfo and gnupg_gettrustlist return false if the listing fails
- gnupg_addsignkey and gnupg_adddecryptkey fail if the passphrase contains a null byte
- gnupg_import fails only if no key is imported and reports an error in that case

## 1.5.0
- no backward incompatible changes

## 1.4.0
- gnupg_decryptverify $plaintext reference can no longer be passed in
  call_user_func_array which is conformant to user space code.
  See https://github.com/php-gnupg/php-gnupg/issues/4 for more details.

