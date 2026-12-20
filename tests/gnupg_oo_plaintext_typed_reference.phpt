--TEST--
verify and decryptverify with plaintext referencing typed property
--SKIPIF--
<?php
if (!class_exists("gnupg")) die("skip");
if (PHP_VERSION_ID < 70400) die("skip: PHP 7.4 or newer required");
?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

class PlaintextHolder
{
    public int $number = 1;
    public ?string $text = null;
}

$gpg = gnupgt::create_instance();
$gpg->seterrormode(gnupg::ERROR_WARNING);
$gpg->setsignmode(gnupg::SIG_MODE_NORMAL);
$gpg->addsignkey($fingerprint, $passphrase);
$gpg->addencryptkey($fingerprint);
$gpg->adddecryptkey($fingerprint, $passphrase);

$signed = $gpg->sign($plaintext);
$enc = $gpg->encryptsign($plaintext);

$holder = new PlaintextHolder();
try {
    $gpg->verify($signed, false, $holder->number);
} catch (TypeError $e) {
    echo $e->getMessage(), "\n";
}
var_dump($holder->number);
$ret = $gpg->verify($signed, false, $holder->text);
var_dump(is_array($ret) && count($ret) === 1);
var_dump($holder->text);

$holder = new PlaintextHolder();
try {
    $gpg->decryptverify($enc, $holder->number);
} catch (TypeError $e) {
    echo $e->getMessage(), "\n";
}
var_dump($holder->number);
$ret = $gpg->decryptverify($enc, $holder->text);
var_dump(is_array($ret) && count($ret) === 1);
var_dump($holder->text);
?>
--EXPECT--
Cannot assign string to reference held by property PlaintextHolder::$number of type int
int(1)
bool(true)
string(7) "foo bar"
Cannot assign string to reference held by property PlaintextHolder::$number of type int
int(1)
bool(true)
string(7) "foo bar"
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
