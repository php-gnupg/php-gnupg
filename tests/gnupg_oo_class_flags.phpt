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
    // exception is thrown since PHP 8.1 and warning is triggered in older versions
    $ret = false;
    try {
        $ret = @unserialize(sprintf('O:%d:"%s":0:{}', strlen($class), $class));
    } catch (Exception $e) {
    }
    var_dump($ret);
}
?>
--EXPECT--
bool(true)
Serialization of 'gnupg' is not allowed
bool(false)
bool(true)
Serialization of 'gnupg_keylistiterator' is not allowed
bool(false)
