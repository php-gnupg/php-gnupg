--TEST--
encrypt and decrypt a text with post-quantum Kyber keys
--SKIPIF--
<?php
if (!class_exists("gnupg")) die("skip");
if (!defined("GNUPG_PK_KYBER")) die("skip gpgme without Kyber support");
require_once "gnupgt.inc";
if (!gnupgt::gpg_supports_kyber()) die("skip gpg without Kyber support");
?>
--FILE--
<?php
require_once "gnupgt.inc";
$uid = "PQC Test <pqc@example.org>";
var_dump(gnupg::PK_KYBER === GNUPG_PK_KYBER);

// default Kyber 768 variant and explicitly selected Kyber 1024 variant
foreach (array(null, "kyber1024_bp384") as $subkey_algo) {
    echo "subkey algo: ", is_null($subkey_algo) ? "default" : $subkey_algo, "\n";
    var_dump(gnupgt::generate_pqc_key($uid, $passphrase, $subkey_algo));

    $gpg = gnupgt::create_instance();
    $gpg->seterrormode(gnupg::ERROR_WARNING);

    $keys = $gpg->keyinfo($uid);
    var_dump(count($keys));
    $kyber_subkeys = array();
    foreach ($keys[0]["subkeys"] as $subkey) {
        if ($subkey["pubkey_algo"] === gnupg::PK_KYBER) {
            $kyber_subkeys[] = $subkey;
        }
    }
    var_dump(count($kyber_subkeys));
    var_dump($kyber_subkeys[0]["can_encrypt"]);
    var_dump($kyber_subkeys[0]["can_sign"]);
    var_dump($kyber_subkeys[0]["length"]);
    var_dump($kyber_subkeys[0]["curve"]);
    var_dump($kyber_subkeys[0]["pubkey_algo_name"]);
    var_dump($kyber_subkeys[0]["pubkey_algo_string"]);
    var_dump($keys[0]["subkeys"][0]["pubkey_algo_string"]);

    $key_fingerprint = $keys[0]["subkeys"][0]["fingerprint"];
    $gpg->addencryptkey($key_fingerprint);
    $enc = $gpg->encrypt($plaintext);
    var_dump(is_string($enc));

    $gpg = gnupgt::create_instance();
    $gpg->seterrormode(gnupg::ERROR_WARNING);
    $gpg->adddecryptkey($key_fingerprint, $passphrase);
    var_dump($gpg->decrypt($enc));
}
?>
--EXPECT--
bool(true)
subkey algo: default
bool(true)
int(1)
int(1)
bool(true)
bool(false)
int(768)
string(11) "ky768_bp256"
string(5) "KYBER"
string(11) "ky768_bp256"
string(15) "brainpoolP384r1"
bool(true)
string(7) "foo bar"
subkey algo: kyber1024_bp384
bool(true)
int(1)
int(1)
bool(true)
bool(false)
int(1024)
string(12) "ky1024_bp384"
string(5) "KYBER"
string(12) "ky1024_bp384"
string(15) "brainpoolP384r1"
bool(true)
string(7) "foo bar"
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
