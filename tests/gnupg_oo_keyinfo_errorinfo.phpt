--TEST--
keyinfo does not leave error in error info
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

$gpg = new gnupg();
var_dump(count($gpg->keyinfo("")));
$info = $gpg->geterrorinfo();
var_dump($info["gpgme_code"]);
?>
--EXPECT--
int(1)
int(0)
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
