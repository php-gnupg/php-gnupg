--TEST--
key list iterator
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::import_key();

$it = new gnupg_keylistiterator();
var_dump($it->valid());
var_dump($it->current());
var_dump($it->key());

foreach (new gnupg_keylistiterator($fingerprint) as $fpr => $uid) {
    var_dump($fpr === $fingerprint);
    var_dump($uid);
}

$count = 0;
foreach (new gnupg_keylistiterator("no-such-key@example.invalid") as $fpr => $uid) {
    $count++;
}
var_dump($count);

$it = new gnupg_keylistiterator();
$it->rewind();
var_dump($it->valid());
var_dump($it->next());
var_dump($it->valid());
var_dump($it->current());

$rc = new ReflectionMethod("gnupg_keylistiterator", "__construct");
var_dump($rc->getNumberOfRequiredParameters());
?>
--EXPECT--
bool(false)
NULL
NULL
bool(true)
string(25) "PHP GnuPG <gnupg@php.net>"
int(0)
bool(true)
NULL
bool(false)
NULL
int(0)
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
