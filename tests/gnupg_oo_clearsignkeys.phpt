--TEST--
clear sign keys
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

$gpg = new gnupg();
$gpg->addsignkey($fingerprint, $passphrase);
var_dump($gpg->clearsignkeys());
var_dump($gpg->sign($plaintext));
var_dump($gpg->geterror());
$gpg->addsignkey($fingerprint, $passphrase);
var_dump(gnupg_clearsignkeys($gpg));
var_dump(gnupg_sign($gpg, $plaintext));
$gpg->addsignkey($fingerprint, $passphrase);
var_dump(is_string($gpg->sign($plaintext)));
?>
--EXPECT--
bool(true)
bool(false)
string(17) "no passphrase set"
bool(true)
bool(false)
bool(true)
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
