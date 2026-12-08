--TEST--
clear decrypt keys
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

$gpg = new gnupg();
$gpg->addencryptkey($fingerprint);
$enc = $gpg->encrypt($plaintext);

$gpg = new gnupg();
$gpg->adddecryptkey($fingerprint, $passphrase);
var_dump($gpg->cleardecryptkeys());
var_dump($gpg->decrypt($enc));
$gpg->adddecryptkey($fingerprint, $passphrase);
var_dump(gnupg_cleardecryptkeys($gpg));
var_dump(gnupg_decrypt($gpg, $enc));
$gpg->adddecryptkey($fingerprint, $passphrase);
var_dump($gpg->decrypt($enc));
?>
--EXPECT--
bool(true)
bool(false)
bool(true)
bool(false)
string(7) "foo bar"
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
