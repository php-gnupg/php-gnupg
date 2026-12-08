<?php

/**
 * @generate-class-entries
 * @generate-legacy-arginfo
 */

function gnupg_init(array $options = []): gnupg {}

function gnupg_keyinfo(gnupg $gnupg, string $pattern, bool $secret_only = false): array|false {}

/** @param string $plaintext */
function gnupg_verify(gnupg $gnupg, string $text, string|false $signature, &$plaintext = null): array|false {}

function gnupg_getengineinfo(gnupg $gnupg): array {}

function gnupg_geterror(gnupg $gnupg): string|false {}

function gnupg_geterrorinfo(gnupg $gnupg): array {}

function gnupg_clearsignkeys(gnupg $gnupg): bool {}

function gnupg_clearencryptkeys(gnupg $gnupg): bool {}

function gnupg_cleardecryptkeys(gnupg $gnupg): bool {}

function gnupg_setarmor(gnupg $gnupg, int $armor): bool {}

function gnupg_encrypt(gnupg $gnupg, string $text): string|false {}

function gnupg_decrypt(gnupg $gnupg, string $enctext): string|false {}

function gnupg_export(gnupg $gnupg, string $pattern): string|false {}

function gnupg_import(gnupg $gnupg, string $key): array|false {}

function gnupg_getprotocol(gnupg $gnupg): int {}

function gnupg_setsignmode(gnupg $gnupg, int $signmode): bool {}

function gnupg_sign(gnupg $gnupg, string $text): string|false {}

function gnupg_encryptsign(gnupg $gnupg, string $text): string|false {}

/** @param string $plaintext */
function gnupg_decryptverify(gnupg $gnupg, string $enctext, &$plaintext): array|false {}

function gnupg_addsignkey(gnupg $gnupg, string $key, ?string $passphrase = null): bool {}

function gnupg_addencryptkey(gnupg $gnupg, string $key): bool {}

function gnupg_adddecryptkey(gnupg $gnupg, string $key, string $passphrase): bool {}

function gnupg_deletekey(gnupg $gnupg, string $key, bool $allow_secret = false): bool {}

#if GPGME_VERSION_NUMBER < 0x020000
function gnupg_gettrustlist(gnupg $gnupg, string $pattern): array|false {}
#endif

function gnupg_listsignatures(gnupg $gnupg, string $keyid): array|false {}

function gnupg_seterrormode(gnupg $gnupg, int $errormode): bool {}

/**
 * @strict-properties
 * @not-serializable
 */
final class gnupg
{
    public function __construct(array $options = []) {}

    /** @alias gnupg_keyinfo */
    public function keyinfo(string $pattern, bool $secret_only = false): array|false {}

    /**
     * @param string $plaintext
     * @alias gnupg_verify
     */
    public function verify(string $text, string|false $signature, &$plaintext = null): array|false {}

    /** @alias gnupg_getengineinfo */
    public function getengineinfo(): array {}

    /** @alias gnupg_geterror */
    public function geterror(): string|false {}

    /** @alias gnupg_geterrorinfo */
    public function geterrorinfo(): array {}

    /** @alias gnupg_clearsignkeys */
    public function clearsignkeys(): bool {}

    /** @alias gnupg_clearencryptkeys */
    public function clearencryptkeys(): bool {}

    /** @alias gnupg_cleardecryptkeys */
    public function cleardecryptkeys(): bool {}

    /** @alias gnupg_setarmor */
    public function setarmor(int $armor): bool {}

    /** @alias gnupg_encrypt */
    public function encrypt(string $text): string|false {}

    /** @alias gnupg_decrypt */
    public function decrypt(string $enctext): string|false {}

    /** @alias gnupg_export */
    public function export(string $pattern): string|false {}

    /** @alias gnupg_import */
    public function import(string $key): array|false {}

    /** @alias gnupg_getprotocol */
    public function getprotocol(): int {}

    /** @alias gnupg_setsignmode */
    public function setsignmode(int $signmode): bool {}

    /** @alias gnupg_sign */
    public function sign(string $text): string|false {}

    /** @alias gnupg_encryptsign */
    public function encryptsign(string $text): string|false {}

    /**
     * @param string $plaintext
     * @alias gnupg_decryptverify
     */
    public function decryptverify(string $enctext, &$plaintext): array|false {}

    /** @alias gnupg_addsignkey */
    public function addsignkey(string $key, ?string $passphrase = null): bool {}

    /** @alias gnupg_addencryptkey */
    public function addencryptkey(string $key): bool {}

    /** @alias gnupg_adddecryptkey */
    public function adddecryptkey(string $key, string $passphrase): bool {}

    /** @alias gnupg_deletekey */
    public function deletekey(string $key, bool $allow_secret = false): bool {}

#if GPGME_VERSION_NUMBER < 0x020000
    /** @alias gnupg_gettrustlist */
    public function gettrustlist(string $pattern): array|false {}
#endif

    /** @alias gnupg_listsignatures */
    public function listsignatures(string $keyid): array|false {}

    /** @alias gnupg_seterrormode */
    public function seterrormode(int $errormode): bool {}
}
