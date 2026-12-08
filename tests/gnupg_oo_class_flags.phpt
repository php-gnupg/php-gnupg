--TEST--
classes are final and not serializable
--SKIPIF--
<?php if(!class_exists("gnupg")) die("skip"); ?>
--FILE--
<?php
foreach (array("gnupg", "gnupg_keylistiterator") as $class) {
    $rc = new ReflectionClass($class);
    var_dump($rc->isFinal());
    try {
        serialize(new $class());
    } catch (Exception $e) {
        echo $e->getMessage(), "\n";
    }
    try {
        unserialize(sprintf('O:%d:"%s":0:{}', strlen($class), $class));
    } catch (Exception $e) {
        echo $e->getMessage(), "\n";
    }
}
?>
--EXPECT--
bool(true)
Serialization of 'gnupg' is not allowed
Unserialization of 'gnupg' is not allowed
bool(true)
Serialization of 'gnupg_keylistiterator' is not allowed
Unserialization of 'gnupg_keylistiterator' is not allowed
