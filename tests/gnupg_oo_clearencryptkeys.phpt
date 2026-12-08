--TEST--
clear encrypt keys
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

$gpg = new gnupg();
$gpg->addencryptkey($fingerprint);
var_dump(is_string($gpg->encrypt($plaintext)));
var_dump($gpg->clearencryptkeys());
var_dump($gpg->encrypt($plaintext));
var_dump($gpg->geterror());
$gpg->addencryptkey($fingerprint);
var_dump(gnupg_clearencryptkeys($gpg));
var_dump(gnupg_encrypt($gpg, $plaintext));
$gpg->addencryptkey($fingerprint);
var_dump(is_string($gpg->encrypt($plaintext)));
?>
--EXPECT--
bool(true)
bool(true)
bool(false)
string(25) "no key for encryption set"
bool(true)
bool(false)
bool(true)
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
