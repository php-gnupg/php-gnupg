--TEST--
error of failed operation is not returned after successful operation
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

$gpg = gnupgt::create_instance();
var_dump($gpg->setsignmode(99));
var_dump($gpg->geterror());
var_dump(count($gpg->keyinfo($fingerprint)));
var_dump($gpg->geterror());
$info = $gpg->geterrorinfo();
var_dump($info["generic_message"]);
?>
--EXPECT--
bool(false)
string(16) "invalid signmode"
int(1)
bool(false)
bool(false)
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
