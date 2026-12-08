--TEST--
get protocol
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

$gpg = new gnupg();
var_dump($gpg->getprotocol() === gnupg::PROTOCOL_OpenPGP);
var_dump(gnupg_getprotocol($gpg) === GNUPG_PROTOCOL_OpenPGP);
?>
--EXPECT--
bool(true)
bool(true)
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
