--TEST--
verify with invalid signed text and reused plaintext variable
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

$gpg = new gnupg();
var_dump($gpg->verify(false, "signature"));
var_dump($gpg->verify(false, false));

$gpg->setsignmode(gnupg::SIG_MODE_NORMAL);
$gpg->addsignkey($fingerprint, $passphrase);
$signed = $gpg->sign($plaintext);
$out = str_repeat("previous value ", 2);
$ret = $gpg->verify($signed, false, $out);
var_dump(count($ret));
var_dump($out);
?>
--EXPECT--
bool(false)
bool(false)
int(1)
string(7) "foo bar"
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
