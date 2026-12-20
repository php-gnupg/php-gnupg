--TEST--
import a new key into the keyring
--SKIPIF--
<?php if (!extension_loaded("gnupg")) die("skip"); ?>
--FILE--
<?php
require_once "gnupgt.inc";
gnupgt::reset_key();

$gpg = gnupg_init();
gnupg_seterrormode($gpg, GNUPG_ERROR_WARNING);
$ret = gnupg_import($gpg, $testkey);
// the number of import records depends on the GnuPG version
$imports = $ret['imports'];
unset($ret['imports']);
var_dump($ret);
var_dump(count($imports) > 0);
foreach ($imports as $import) {
    if ($import['fingerprint'] !== $fingerprint || $import['result'] !== 0) {
        var_dump($import);
    }
}
?>
--EXPECT--
array(14) {
  ["imported"]=>
  int(1)
  ["unchanged"]=>
  int(0)
  ["newuserids"]=>
  int(0)
  ["newsubkeys"]=>
  int(0)
  ["secretimported"]=>
  int(1)
  ["secretunchanged"]=>
  int(0)
  ["newsignatures"]=>
  int(0)
  ["skippedkeys"]=>
  int(0)
  ["considered"]=>
  int(1)
  ["nouserid"]=>
  int(0)
  ["newrevocations"]=>
  int(0)
  ["secretread"]=>
  int(1)
  ["notimported"]=>
  int(0)
  ["fingerprint"]=>
  string(40) "2DF0DD02DC9B70B7F64F572E669E775E0A6284B3"
}
bool(true)
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>