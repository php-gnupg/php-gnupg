--TEST--
dynamic properties are not allowed
--SKIPIF--
<?php
if (!class_exists("gnupg")) die("skip");
if (PHP_VERSION_ID < 80000) die("skip PHP 8.0+ only");
?>
--FILE--
<?php
foreach (array("gnupg", "gnupg_keylistiterator") as $class) {
    $obj = new $class();
    try {
        $obj->foo = 1;
    } catch (Error $e) {
        echo $e->getMessage(), "\n";
    }
}
?>
--EXPECT--
Cannot create dynamic property gnupg::$foo
Cannot create dynamic property gnupg_keylistiterator::$foo
