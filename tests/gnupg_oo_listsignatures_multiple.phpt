--TEST--
list signatures with multiple signatures of one signer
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

// Alice is certified by Bob, the certification is then revoked and Alice is certified by Bob again.
// Carol is certified by Bob and the certification is then revoked.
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

$alice = '6D0675CBA47FA24AF19368381CDDD217BDCBF959';
$bob = '4151461B10D57F71D8A6F600A70BB0147DECE44F';
$carol = 'C6A93E1FFD99529386AF85846BBEFEFA3B89DBFC';

function print_signature($sig, $indent = '')
{
    printf(
        "%s%s class=0x%02x revoked=%s timestamp=%d good=%s\n",
        $indent,
        $sig['keyid'],
        $sig['sig_class'],
        var_export($sig['revoked'], true),
        $sig['timestamp'],
        var_export($sig['status'] === 0, true)
    );
}

function print_signatures($gpg, $fingerprint)
{
    foreach ($gpg->listsignatures($fingerprint) as $uid => $signers) {
        echo $uid, "\n";
        ksort($signers);
        foreach ($signers as $keyid => $signer) {
            print_signature($signer, '  ');
            // the order of signatures depends on their order in the keyring
            usort($signer['signatures'], function ($a, $b) {
                return $a['timestamp'] - $b['timestamp'];
            });
            foreach ($signer['signatures'] as $sig) {
                print_signature($sig, '    ');
            }
        }
    }
}

gnupgt::reset_key();
$gpg = gnupgt::create_instance();
$gpg->seterrormode(gnupg::ERROR_WARNING);
var_dump(is_array($gpg->import($keys)));

print_signatures($gpg, $alice);
print_signatures($gpg, $carol);

// the signatures cannot be checked without the key of the signer
var_dump($gpg->deletekey($bob));
print_signatures($gpg, $carol);
?>
--EXPECT--
bool(true)
Sig Alice <alice@example.org>
  1CDDD217BDCBF959 class=0x13 revoked=false timestamp=1797786924 good=true
    1CDDD217BDCBF959 class=0x13 revoked=false timestamp=1797786924 good=true
  A70BB0147DECE44F class=0x10 revoked=false timestamp=1797786930 good=true
    A70BB0147DECE44F class=0x10 revoked=false timestamp=1797786926 good=true
    A70BB0147DECE44F class=0x30 revoked=true timestamp=1797786928 good=true
    A70BB0147DECE44F class=0x10 revoked=false timestamp=1797786930 good=true
Sig Carol <carol@example.org>
  6BBEFEFA3B89DBFC class=0x13 revoked=false timestamp=1797786924 good=true
    6BBEFEFA3B89DBFC class=0x13 revoked=false timestamp=1797786924 good=true
  A70BB0147DECE44F class=0x30 revoked=true timestamp=1797786928 good=true
    A70BB0147DECE44F class=0x10 revoked=false timestamp=1797786926 good=true
    A70BB0147DECE44F class=0x30 revoked=true timestamp=1797786928 good=true
bool(true)
Sig Carol <carol@example.org>
  6BBEFEFA3B89DBFC class=0x13 revoked=false timestamp=1797786924 good=true
    6BBEFEFA3B89DBFC class=0x13 revoked=false timestamp=1797786924 good=true
  A70BB0147DECE44F class=0x30 revoked=true timestamp=1797786928 good=false
    A70BB0147DECE44F class=0x10 revoked=false timestamp=1797786926 good=false
    A70BB0147DECE44F class=0x30 revoked=true timestamp=1797786928 good=false
--CLEAN--
<?php
require_once "gnupgt.inc";
gnupgt::delete_key();
?>
