--TEST--
addsignkey and adddecryptkey with passphrase containing null byte
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

$gpg = gnupgt::create_instance();
var_dump($gpg->addsignkey($fingerprint, $passphrase . "\0" . $passphrase));
var_dump($gpg->geterror());
var_dump($gpg->adddecryptkey($fingerprint, $passphrase . "\0"));
var_dump($gpg->geterror());
var_dump($gpg->addsignkey($fingerprint, $passphrase));
var_dump($gpg->adddecryptkey($fingerprint, $passphrase));
var_dump($gpg->geterror());
?>
--EXPECT--
bool(false)
string(38) "passphrase must not contain null bytes"
bool(false)
string(38) "passphrase must not contain null bytes"
bool(true)
bool(true)
bool(false)
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
