--TEST--
decrypt with passphrases ending with new line
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_keys();

$gpg = gnupgt::create_instance();
$gpg->seterrormode(gnupg::ERROR_WARNING);
$gpg->addencryptkey($fingerprint);
$gpg->addencryptkey($fingerprint2);
$enc = $gpg->encrypt($plaintext);

// the new line of the first passphrase must not be used as the passphrase of the second key
$gpg = gnupgt::create_instance();
$gpg->seterrormode(gnupg::ERROR_WARNING);
var_dump($gpg->adddecryptkey($fingerprint, "invalid\n"));
var_dump($gpg->adddecryptkey($fingerprint2, $passphrase2 . "\n"));
var_dump($gpg->decrypt($enc));
?>
--EXPECT--
bool(true)
bool(true)
string(7) "foo bar"
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
