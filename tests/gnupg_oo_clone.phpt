--TEST--
cloning is not allowed
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

try {
    $gpg = clone new gnupg();
} catch (Error $e) {
    echo $e->getMessage(), "\n";
}
try {
    $it = clone new gnupg_keylistiterator();
} catch (Error $e) {
    echo $e->getMessage(), "\n";
}
?>
--EXPECT--
Trying to clone an uncloneable object of class gnupg
Trying to clone an uncloneable object of class gnupg_keylistiterator
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
