--TEST--
verify and decryptverify with plaintext holding object that changes it in destructor
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

class PlaintextChanger
{
    public function __destruct()
    {
        global $plain;
        var_dump($plain);
        // release the last reference to this object
        $plain = "changed in destructor";
    }
}

$gpg = gnupgt::create_instance();
$gpg->seterrormode(gnupg::ERROR_WARNING);
$gpg->setsignmode(gnupg::SIG_MODE_NORMAL);
$gpg->addsignkey($fingerprint, $passphrase);
$gpg->addencryptkey($fingerprint);
$gpg->adddecryptkey($fingerprint, $passphrase);

$signed = $gpg->sign($plaintext);
$plain = new PlaintextChanger();
$ret = $gpg->verify($signed, false, $plain);
var_dump(is_array($ret) && count($ret) === 1);
var_dump($plain);

$enc = $gpg->encryptsign($plaintext);
$plain = new PlaintextChanger();
$ret = $gpg->decryptverify($enc, $plain);
var_dump(is_array($ret) && count($ret) === 1);
var_dump($plain);
?>
--EXPECT--
string(7) "foo bar"
bool(true)
string(21) "changed in destructor"
string(7) "foo bar"
bool(true)
string(21) "changed in destructor"
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
