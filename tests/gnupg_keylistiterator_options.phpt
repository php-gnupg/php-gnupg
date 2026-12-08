--TEST--
key list iterator with home_dir and file_name options
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::reset_key();

$homedir = __DIR__ . '/iterator_home';
if (!is_dir($homedir)) {
    mkdir($homedir, 0700);
}
$options = array('home_dir' => $homedir);
$file_name = getenv("GNUPGFILENAME");
if ($file_name) {
    $options['file_name'] = $file_name;
}

$gpg = new gnupg($options);
$gpg->import($testkey);

// default home directory is empty
var_dump(count(iterator_to_array(new gnupg_keylistiterator())));

// custom home directory contains the imported key
$keys = iterator_to_array(new gnupg_keylistiterator(null, $options));
var_dump(count($keys));
var_dump(isset($keys[$fingerprint]));
var_dump(count(iterator_to_array(new gnupg_keylistiterator($fingerprint, $options))));
var_dump(count(iterator_to_array(new gnupg_keylistiterator("no-such-key@example.invalid", $options))));

try {
    new gnupg_keylistiterator(null, array('home_dir' => 1));
} catch (Exception $e) {
    echo $e->getMessage(), "\n";
}
try {
    new gnupg(array('file_name' => array()));
} catch (Exception $e) {
    echo $e->getMessage(), "\n";
}

$rm = new ReflectionMethod("gnupg_keylistiterator", "__construct");
var_dump($rm->getNumberOfParameters());
var_dump($rm->getNumberOfRequiredParameters());
?>
--EXPECT--
int(0)
int(1)
bool(true)
int(1)
int(0)
Option home_dir must be a string
Option file_name must be a string
int(2)
int(0)
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
gnupgt::delete_key(__DIR__ . '/iterator_home');
?>
