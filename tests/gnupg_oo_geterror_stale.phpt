--TEST--
error of failed operation is not hidden by previous error
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

$gpg = new gnupg();
$gpg->setsignmode(99);
var_dump($gpg->geterror());
var_dump($gpg->decrypt("invalid data"));
var_dump($gpg->geterror());
?>
--EXPECT--
string(16) "invalid signmode"
bool(false)
string(14) "decrypt failed"
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
