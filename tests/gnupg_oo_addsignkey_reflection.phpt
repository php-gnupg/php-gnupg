--TEST--
addsignkey passphrase is optional in reflection
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

$rm = new ReflectionMethod("gnupg", "addsignkey");
var_dump($rm->getNumberOfRequiredParameters());
var_dump($rm->getNumberOfParameters());
$rf = new ReflectionFunction("gnupg_addsignkey");
var_dump($rf->getNumberOfRequiredParameters());
var_dump($rf->getNumberOfParameters());
?>
--EXPECT--
int(1)
int(2)
int(2)
int(3)
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
