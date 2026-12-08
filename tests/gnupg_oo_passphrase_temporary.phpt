--TEST--
sign and decrypt with passphrase passed as temporary string
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

$gpg = new gnupg();
$gpg->seterrormode(gnupg::ERROR_WARNING);
$gpg->setsignmode(gnupg::SIG_MODE_NORMAL);
$gpg->addsignkey($fingerprint, str_repeat("bla", 2));
$gpg->addencryptkey($fingerprint);
$gpg->adddecryptkey($fingerprint, str_repeat("bla", 2));
// reuse the memory of the released passphrase strings
$junk = array();
for ($i = 0; $i < 100; $i++) {
    $junk[] = str_repeat("x", 6) . $i;
}
$enc = $gpg->encryptsign($plaintext);
$dec = false;
$ret = $gpg->decryptverify($enc, $dec);
var_dump(is_array($ret) && count($ret) === 1);
var_dump($dec);
?>
--EXPECT--
bool(true)
string(7) "foo bar"
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
