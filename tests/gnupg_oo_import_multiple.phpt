--TEST--
import multiple keys
--SKIPIF--
<?php
if (!class_exists("gnupg")) die("skip");
if (substr(PHP_OS, 0, 3) === "WIN") die("skip: shell script is used");
require_once "gnupgt.inc";
if (gnupgt::gpg_version_compare("2.1", "lt")) {
    die("skip: GnuPG 2.1 or newer required");
}
?>
--FILE--
<?php
require_once "gnupgt.inc";

$keys = <<<EOF
-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEaygNLBYJKwYBBAHaRw8BAQdAuRQWy0KukyPNnxfV9HjOwAJAPokIuK8HSFhU
dZmGH1K0HVNpZyBBbGljZSA8YWxpY2VAZXhhbXBsZS5vcmc+iHgEMBYKACAWIQRB
UUYbENV/cdim9gCnC7AUfezkTwUCaygNMAIdAAAKCRCnC7AUfezkT4DOAQDQQzxI
IqxeqOB2cThIXCZDSptMn805Qo4Ibh8L+YQcIQEAojy2MsgB77J2NEVCNpbFQKyA
2DTKcMLgTdYR+/4WzAuIkwQTFgoAOxYhBG0Gdcukf6JK8ZNoOBzd0he9y/lZBQJr
KA0sAhsDBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheAAAoJEBzd0he9y/lZNbsB
AOMWTjUl3lbb3vYgskvwEHcfOe4HNJWajhvBc0c2ynjBAQC4RTdoFvumSH59Z8EW
w4QOO7CjjDD1lvvQ33WN6S2YBYh1BBAWCgAdFiEEQVFGGxDVf3HYpvYApwuwFH3s
5E8FAmsoDS4ACgkQpwuwFH3s5E+7lgEAuGJ5wOhyBFu9Ue3CB3Fysy8mlu3pgfUA
ysqezOJHs38BAJYodODvo+duLvrB3pVEFdKQx0qWz+LPId8+T/GKescLiHUEEBYK
AB0WIQRBUUYbENV/cdim9gCnC7AUfezkTwUCaygNMgAKCRCnC7AUfezkT5lbAQC1
Bii0gUqkLtwPMqr5zmPFFguhgfBsF8tBjVEr3/dWXgD7B/xKNhS6tiUn8xMYnMF0
iSeIwk+S6jqfomh6+Q9H1giYMwRrKA0sFgkrBgEEAdpHDwEBB0DmXkMG6TF+2+mu
4yAf6fbhSVCuRdpWaJGe+0Xu+O/ALrQZU2lnIEJvYiA8Ym9iQGV4YW1wbGUub3Jn
PoiTBBMWCgA7FiEEQVFGGxDVf3HYpvYApwuwFH3s5E8FAmsoDSwCGwMFCwkIBwIC
IgIGFQoJCAsCBBYCAwECHgcCF4AACgkQpwuwFH3s5E/hWgD/Rbtpz0ICjfSJdLjD
BQofcX4pduzxb4XWNbO0kGBljjQBAOUrMV5+rwJDTHQt3e7CXXAYZzHd0HPCiY+X
RY8wSs4OmDMEaygNLBYJKwYBBAHaRw8BAQdAD9dYffpLpI77GCZJiSWEw9wriBnX
k/vWafNKRD+ZRXe0HVNpZyBDYXJvbCA8Y2Fyb2xAZXhhbXBsZS5vcmc+iHgEMBYK
ACAWIQRBUUYbENV/cdim9gCnC7AUfezkTwUCaygNMAIdAAAKCRCnC7AUfezkT7Ts
AP9c6xZhWW8OCgGmS9Wf7lEpBGcYxBD91TKEMTuZAKBESgD/aKEvtnsCLr3UewDT
9f1tXzdqR9AB1cj6OA7Y0n/kiwmIkwQTFgoAOxYhBMapPh/9mVKThq+FhGu+/vo7
idv8BQJrKA0sAhsDBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheAAAoJEGu+/vo7
idv8PLABAObx7Tby+/P8WuiX5/fJu9r752ExYwZkdOi58TbmlicxAP9NcaTbPAtf
aohXTZZNLYA0vRA4FqnDD19MLb2NFx/sD4h1BBAWCgAdFiEEQVFGGxDVf3HYpvYA
pwuwFH3s5E8FAmsoDS4ACgkQpwuwFH3s5E/pCQD/U7O4KhYzolj678UE8HtT0ShH
2iVv1NsO6/kgd+13xFwBAK9RY3b5B71W+FjlAGZgONQUcTfJwkgj9kGDhIYS6MsM
=C1AP
-----END PGP PUBLIC KEY BLOCK-----
EOF;

// the first key with broken self-signature that is skipped during the import
$broken_key = base64_decode(
    "mDMEaygNLBYJKwYBBAHaRw8BAQdAuRQWy0KukyPNnxfV9HjOwAJAPokIuK8HSFhU" .
    "dZmGH1K0HVNpZyBBbGljZSA8YWxpY2VAZXhhbXBsZS5vcmc+iJMEExYKADsWIQRt" .
    "BnXLpH+iSvGTaDgc3dIXvcv5WQUCaygNLAIbAwULCQgHAgIiAgYVCgkICwIEFgID" .
    "AQIeBwIXgAAKCRAc3dIXvcv5WTW7AQDjFk41Jd5W2972ILJL8BB3HznuBzSVmo4b" .
    "wXNHNsp4wQEAuEU3aBb7pkh+fWfBFsOEDjuwo4ww9Zb70N91cuktmAU="
);

function print_import($ret)
{
    if (!is_array($ret)) {
        var_dump($ret);
        return;
    }
    printf(
        "considered=%d imported=%d unchanged=%d nouserid=%d notimported=%d fingerprint=%s\n",
        $ret['considered'],
        $ret['imported'],
        $ret['unchanged'],
        $ret['nouserid'],
        $ret['notimported'],
        $ret['fingerprint']
    );
    foreach ($ret['imports'] as $import) {
        printf(
            "  %s good=%s status=%d\n",
            $import['fingerprint'],
            var_export($import['result'] === 0, true),
            $import['status']
        );
    }
}

// GnuPG wrapper that reports failed import of a key before importing the keys
$gpg_binary = exec("command -v " . escapeshellarg(gnupgt::get_gpg_binary()));
$wrapper = __DIR__ . "/gnupg_oo_import_multiple.sh";
$script = <<<EOF
#!/bin/sh
prev=
for arg in "$@"; do
    if [ "\$prev" = "--status-fd" ]; then
        echo "[GNUPG:] IMPORT_PROBLEM 4 0000000000000000000000000000000000000000" >&\$arg
    fi
    prev=\$arg
done
exec "$gpg_binary" "$@"
EOF;
file_put_contents($wrapper, $script . "\n");
chmod($wrapper, 0755);

gnupgt::reset_key();
$gpg = gnupgt::create_instance();

echo "skipped key\n";
print_import($gpg->import($broken_key));
var_dump($gpg->geterror());
echo "new keys\n";
print_import($gpg->import($keys));
echo "unchanged keys\n";
print_import($gpg->import($keys));

gnupgt::reset_key();
$gpg = new gnupg(array("file_name" => $wrapper));

echo "failed key followed by skipped key\n";
print_import($gpg->import($broken_key));
var_dump($gpg->geterror());
echo "failed key followed by new keys\n";
print_import($gpg->import($keys));
?>
--EXPECT--
skipped key
bool(false)
string(15) "no key imported"
new keys
considered=3 imported=3 unchanged=0 nouserid=0 notimported=0 fingerprint=6D0675CBA47FA24AF19368381CDDD217BDCBF959
  6D0675CBA47FA24AF19368381CDDD217BDCBF959 good=true status=1
  4151461B10D57F71D8A6F600A70BB0147DECE44F good=true status=1
  C6A93E1FFD99529386AF85846BBEFEFA3B89DBFC good=true status=1
unchanged keys
considered=3 imported=0 unchanged=3 nouserid=0 notimported=0 fingerprint=6D0675CBA47FA24AF19368381CDDD217BDCBF959
  6D0675CBA47FA24AF19368381CDDD217BDCBF959 good=true status=0
  4151461B10D57F71D8A6F600A70BB0147DECE44F good=true status=0
  C6A93E1FFD99529386AF85846BBEFEFA3B89DBFC good=true status=0
failed key followed by skipped key
bool(false)
string(15) "no key imported"
failed key followed by new keys
considered=3 imported=3 unchanged=0 nouserid=0 notimported=0 fingerprint=6D0675CBA47FA24AF19368381CDDD217BDCBF959
  0000000000000000000000000000000000000000 good=false status=0
  6D0675CBA47FA24AF19368381CDDD217BDCBF959 good=true status=1
  4151461B10D57F71D8A6F600A70BB0147DECE44F good=true status=1
  C6A93E1FFD99529386AF85846BBEFEFA3B89DBFC good=true status=1
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
@unlink(__DIR__ . "/gnupg_oo_import_multiple.sh");
?>
