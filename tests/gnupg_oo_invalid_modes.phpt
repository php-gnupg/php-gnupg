--TEST--
invalid error mode and sign mode
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

$gpg = new gnupg();
var_dump($gpg->seterrormode(99));
var_dump($gpg->geterror());
var_dump($gpg->setsignmode(99));
var_dump($gpg->geterror());
var_dump(gnupg_seterrormode($gpg, 99));
var_dump(gnupg_setsignmode($gpg, 99));
var_dump($gpg->seterrormode(gnupg::ERROR_SILENT));
var_dump($gpg->setsignmode(gnupg::SIG_MODE_DETACH));
?>
--EXPECT--
bool(false)
string(17) "invalid errormode"
bool(false)
string(16) "invalid signmode"
bool(false)
bool(false)
bool(true)
bool(true)
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
