--TEST--
listsignatures does not change result of following keyinfo
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

$gpg = new gnupg();
$before = $gpg->keyinfo($fingerprint);
var_dump(is_array($gpg->listsignatures($fingerprint)));
$after = $gpg->keyinfo($fingerprint);
var_dump($before === $after);
?>
--EXPECT--
bool(true)
bool(true)
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
