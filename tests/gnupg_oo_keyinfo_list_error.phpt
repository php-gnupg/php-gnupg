--TEST--
keyinfo returns false if the listing of keys fails
--SKIPIF--
<?php
if (!class_exists("gnupg")) die("skip");
if (substr(PHP_OS, 0, 3) === "WIN") die("skip: shell script is used");
?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

// GnuPG wrapper that reports failed search of key database before listing the keys
$gpg_binary = exec("command -v " . escapeshellarg(gnupgt::get_gpg_binary()));
$wrapper = __DIR__ . "/gnupg_oo_keyinfo_list_error.sh";
$script = <<<EOF
#!/bin/sh
prev=
for arg in "$@"; do
    if [ "\$prev" = "--status-fd" ]; then
        echo "[GNUPG:] ERROR keydb_search 33554603" >&\$arg
    fi
    prev=\$arg
done
exec "$gpg_binary" "$@"
EOF;
file_put_contents($wrapper, $script . "\n");
chmod($wrapper, 0755);

$gpg = gnupgt::create_instance();
var_dump(count($gpg->keyinfo("")));

$gpg = new gnupg(array("file_name" => $wrapper));
var_dump($gpg->keyinfo(""));
$info = $gpg->geterrorinfo();
var_dump($info["generic_message"]);
// the error code is GPG_ERR_KEYRING_OPEN
var_dump($info["gpgme_code"] & 0xffff);
?>
--EXPECT--
int(1)
bool(false)
string(19) "could not list keys"
int(171)
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
@unlink(__DIR__ . "/gnupg_oo_keyinfo_list_error.sh");
?>
