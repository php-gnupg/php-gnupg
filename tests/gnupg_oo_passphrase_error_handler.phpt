--TEST--
passphrase callback error is reported after the operation so error handler can use the object
--SKIPIF--
<?php
if (!class_exists("gnupg")) die("skip");
require_once "gnupgt.inc";
if (gnupgt::gpg_version_compare("2.1", "lt")) {
    die("skip: GnuPG 2.1 or newer required");
}
?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

// symmetrically encrypted message so the passphrase callback is called without user ID hint
$msg = <<<EOF
-----BEGIN PGP MESSAGE-----

jA0ECQMK98AjzX+z6FX/0jwBr1Tw79RPxrrxVSO6IN0SEapZNKZ7te+SegBnLOvC
UnN/sMtrQpZVZePqIUoxdvxaqEkWR7HrzRJ8Kfc=
=vTcS
-----END PGP MESSAGE-----
EOF;

$gpg = gnupgt::create_instance();
$gpg->seterrormode(gnupg::ERROR_WARNING);
set_error_handler(function ($errno, $errstr) use ($gpg) {
    echo "error: $errstr\n";
    // this resets the operation of the gnupg object context
    var_dump(count($gpg->keyinfo('')));
    return true;
});
var_dump($gpg->decrypt($msg));
?>
--EXPECT--
error: gnupg::decrypt(): No user ID hint
int(1)
error: gnupg::decrypt(): decrypt failed
int(1)
bool(false)
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
