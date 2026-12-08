/* This is a generated file, edit gnupg.stub.php instead.
 * Stub hash: e210ba25ab230dd12123c0d7b4c8214b8d4aa9fc */

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_init, 0, 0, 0)
	ZEND_ARG_INFO(0, options)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_keyinfo, 0, 0, 2)
	ZEND_ARG_INFO(0, gnupg)
	ZEND_ARG_INFO(0, pattern)
	ZEND_ARG_INFO(0, secret_only)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_verify, 0, 0, 3)
	ZEND_ARG_INFO(0, gnupg)
	ZEND_ARG_INFO(0, text)
	ZEND_ARG_INFO(0, signature)
	ZEND_ARG_INFO(1, plaintext)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_getengineinfo, 0, 0, 1)
	ZEND_ARG_INFO(0, gnupg)
ZEND_END_ARG_INFO()

#define arginfo_gnupg_geterror arginfo_gnupg_getengineinfo

#define arginfo_gnupg_geterrorinfo arginfo_gnupg_getengineinfo

#define arginfo_gnupg_clearsignkeys arginfo_gnupg_getengineinfo

#define arginfo_gnupg_clearencryptkeys arginfo_gnupg_getengineinfo

#define arginfo_gnupg_cleardecryptkeys arginfo_gnupg_getengineinfo

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_setarmor, 0, 0, 2)
	ZEND_ARG_INFO(0, gnupg)
	ZEND_ARG_INFO(0, armor)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_encrypt, 0, 0, 2)
	ZEND_ARG_INFO(0, gnupg)
	ZEND_ARG_INFO(0, text)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_decrypt, 0, 0, 2)
	ZEND_ARG_INFO(0, gnupg)
	ZEND_ARG_INFO(0, enctext)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_export, 0, 0, 2)
	ZEND_ARG_INFO(0, gnupg)
	ZEND_ARG_INFO(0, pattern)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_import, 0, 0, 2)
	ZEND_ARG_INFO(0, gnupg)
	ZEND_ARG_INFO(0, key)
ZEND_END_ARG_INFO()

#define arginfo_gnupg_getprotocol arginfo_gnupg_getengineinfo

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_setsignmode, 0, 0, 2)
	ZEND_ARG_INFO(0, gnupg)
	ZEND_ARG_INFO(0, signmode)
ZEND_END_ARG_INFO()

#define arginfo_gnupg_sign arginfo_gnupg_encrypt

#define arginfo_gnupg_encryptsign arginfo_gnupg_encrypt

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_decryptverify, 0, 0, 3)
	ZEND_ARG_INFO(0, gnupg)
	ZEND_ARG_INFO(0, enctext)
	ZEND_ARG_INFO(1, plaintext)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_addsignkey, 0, 0, 2)
	ZEND_ARG_INFO(0, gnupg)
	ZEND_ARG_INFO(0, key)
	ZEND_ARG_INFO(0, passphrase)
ZEND_END_ARG_INFO()

#define arginfo_gnupg_addencryptkey arginfo_gnupg_import

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_adddecryptkey, 0, 0, 3)
	ZEND_ARG_INFO(0, gnupg)
	ZEND_ARG_INFO(0, key)
	ZEND_ARG_INFO(0, passphrase)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_deletekey, 0, 0, 2)
	ZEND_ARG_INFO(0, gnupg)
	ZEND_ARG_INFO(0, key)
	ZEND_ARG_INFO(0, allow_secret)
ZEND_END_ARG_INFO()

#if GPGME_VERSION_NUMBER < 0x020000
ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_gettrustlist, 0, 0, 2)
	ZEND_ARG_INFO(0, gnupg)
	ZEND_ARG_INFO(0, pattern)
ZEND_END_ARG_INFO()
#endif

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_listsignatures, 0, 0, 2)
	ZEND_ARG_INFO(0, gnupg)
	ZEND_ARG_INFO(0, keyid)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_gnupg_seterrormode, 0, 0, 2)
	ZEND_ARG_INFO(0, gnupg)
	ZEND_ARG_INFO(0, errormode)
ZEND_END_ARG_INFO()

#define arginfo_class_gnupg___construct arginfo_gnupg_init

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_keyinfo, 0, 0, 1)
	ZEND_ARG_INFO(0, pattern)
	ZEND_ARG_INFO(0, secret_only)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_verify, 0, 0, 2)
	ZEND_ARG_INFO(0, text)
	ZEND_ARG_INFO(0, signature)
	ZEND_ARG_INFO(1, plaintext)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_getengineinfo, 0, 0, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_gnupg_geterror arginfo_class_gnupg_getengineinfo

#define arginfo_class_gnupg_geterrorinfo arginfo_class_gnupg_getengineinfo

#define arginfo_class_gnupg_clearsignkeys arginfo_class_gnupg_getengineinfo

#define arginfo_class_gnupg_clearencryptkeys arginfo_class_gnupg_getengineinfo

#define arginfo_class_gnupg_cleardecryptkeys arginfo_class_gnupg_getengineinfo

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_setarmor, 0, 0, 1)
	ZEND_ARG_INFO(0, armor)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_encrypt, 0, 0, 1)
	ZEND_ARG_INFO(0, text)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_decrypt, 0, 0, 1)
	ZEND_ARG_INFO(0, enctext)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_export, 0, 0, 1)
	ZEND_ARG_INFO(0, pattern)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_import, 0, 0, 1)
	ZEND_ARG_INFO(0, key)
ZEND_END_ARG_INFO()

#define arginfo_class_gnupg_getprotocol arginfo_class_gnupg_getengineinfo

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_setsignmode, 0, 0, 1)
	ZEND_ARG_INFO(0, signmode)
ZEND_END_ARG_INFO()

#define arginfo_class_gnupg_sign arginfo_class_gnupg_encrypt

#define arginfo_class_gnupg_encryptsign arginfo_class_gnupg_encrypt

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_decryptverify, 0, 0, 2)
	ZEND_ARG_INFO(0, enctext)
	ZEND_ARG_INFO(1, plaintext)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_addsignkey, 0, 0, 1)
	ZEND_ARG_INFO(0, key)
	ZEND_ARG_INFO(0, passphrase)
ZEND_END_ARG_INFO()

#define arginfo_class_gnupg_addencryptkey arginfo_class_gnupg_import

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_adddecryptkey, 0, 0, 2)
	ZEND_ARG_INFO(0, key)
	ZEND_ARG_INFO(0, passphrase)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_deletekey, 0, 0, 1)
	ZEND_ARG_INFO(0, key)
	ZEND_ARG_INFO(0, allow_secret)
ZEND_END_ARG_INFO()

#if GPGME_VERSION_NUMBER < 0x020000
ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_gettrustlist, 0, 0, 1)
	ZEND_ARG_INFO(0, pattern)
ZEND_END_ARG_INFO()
#endif

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_listsignatures, 0, 0, 1)
	ZEND_ARG_INFO(0, keyid)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_seterrormode, 0, 0, 1)
	ZEND_ARG_INFO(0, errormode)
ZEND_END_ARG_INFO()

ZEND_FUNCTION(gnupg_init);
ZEND_FUNCTION(gnupg_keyinfo);
ZEND_FUNCTION(gnupg_verify);
ZEND_FUNCTION(gnupg_getengineinfo);
ZEND_FUNCTION(gnupg_geterror);
ZEND_FUNCTION(gnupg_geterrorinfo);
ZEND_FUNCTION(gnupg_clearsignkeys);
ZEND_FUNCTION(gnupg_clearencryptkeys);
ZEND_FUNCTION(gnupg_cleardecryptkeys);
ZEND_FUNCTION(gnupg_setarmor);
ZEND_FUNCTION(gnupg_encrypt);
ZEND_FUNCTION(gnupg_decrypt);
ZEND_FUNCTION(gnupg_export);
ZEND_FUNCTION(gnupg_import);
ZEND_FUNCTION(gnupg_getprotocol);
ZEND_FUNCTION(gnupg_setsignmode);
ZEND_FUNCTION(gnupg_sign);
ZEND_FUNCTION(gnupg_encryptsign);
ZEND_FUNCTION(gnupg_decryptverify);
ZEND_FUNCTION(gnupg_addsignkey);
ZEND_FUNCTION(gnupg_addencryptkey);
ZEND_FUNCTION(gnupg_adddecryptkey);
ZEND_FUNCTION(gnupg_deletekey);
#if GPGME_VERSION_NUMBER < 0x020000
ZEND_FUNCTION(gnupg_gettrustlist);
#endif
ZEND_FUNCTION(gnupg_listsignatures);
ZEND_FUNCTION(gnupg_seterrormode);
ZEND_METHOD(gnupg, __construct);

static const zend_function_entry ext_functions[] = {
	ZEND_FE(gnupg_init, arginfo_gnupg_init)
	ZEND_FE(gnupg_keyinfo, arginfo_gnupg_keyinfo)
	ZEND_FE(gnupg_verify, arginfo_gnupg_verify)
	ZEND_FE(gnupg_getengineinfo, arginfo_gnupg_getengineinfo)
	ZEND_FE(gnupg_geterror, arginfo_gnupg_geterror)
	ZEND_FE(gnupg_geterrorinfo, arginfo_gnupg_geterrorinfo)
	ZEND_FE(gnupg_clearsignkeys, arginfo_gnupg_clearsignkeys)
	ZEND_FE(gnupg_clearencryptkeys, arginfo_gnupg_clearencryptkeys)
	ZEND_FE(gnupg_cleardecryptkeys, arginfo_gnupg_cleardecryptkeys)
	ZEND_FE(gnupg_setarmor, arginfo_gnupg_setarmor)
	ZEND_FE(gnupg_encrypt, arginfo_gnupg_encrypt)
	ZEND_FE(gnupg_decrypt, arginfo_gnupg_decrypt)
	ZEND_FE(gnupg_export, arginfo_gnupg_export)
	ZEND_FE(gnupg_import, arginfo_gnupg_import)
	ZEND_FE(gnupg_getprotocol, arginfo_gnupg_getprotocol)
	ZEND_FE(gnupg_setsignmode, arginfo_gnupg_setsignmode)
	ZEND_FE(gnupg_sign, arginfo_gnupg_sign)
	ZEND_FE(gnupg_encryptsign, arginfo_gnupg_encryptsign)
	ZEND_FE(gnupg_decryptverify, arginfo_gnupg_decryptverify)
	ZEND_FE(gnupg_addsignkey, arginfo_gnupg_addsignkey)
	ZEND_FE(gnupg_addencryptkey, arginfo_gnupg_addencryptkey)
	ZEND_FE(gnupg_adddecryptkey, arginfo_gnupg_adddecryptkey)
	ZEND_FE(gnupg_deletekey, arginfo_gnupg_deletekey)
#if GPGME_VERSION_NUMBER < 0x020000
	ZEND_FE(gnupg_gettrustlist, arginfo_gnupg_gettrustlist)
#endif
	ZEND_FE(gnupg_listsignatures, arginfo_gnupg_listsignatures)
	ZEND_FE(gnupg_seterrormode, arginfo_gnupg_seterrormode)
	ZEND_FE_END
};

static const zend_function_entry class_gnupg_methods[] = {
	ZEND_ME(gnupg, __construct, arginfo_class_gnupg___construct, ZEND_ACC_PUBLIC)
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("keyinfo", zif_gnupg_keyinfo, arginfo_class_gnupg_keyinfo, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("keyinfo", zif_gnupg_keyinfo, arginfo_class_gnupg_keyinfo, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("verify", zif_gnupg_verify, arginfo_class_gnupg_verify, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("verify", zif_gnupg_verify, arginfo_class_gnupg_verify, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("getengineinfo", zif_gnupg_getengineinfo, arginfo_class_gnupg_getengineinfo, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("getengineinfo", zif_gnupg_getengineinfo, arginfo_class_gnupg_getengineinfo, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("geterror", zif_gnupg_geterror, arginfo_class_gnupg_geterror, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("geterror", zif_gnupg_geterror, arginfo_class_gnupg_geterror, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("geterrorinfo", zif_gnupg_geterrorinfo, arginfo_class_gnupg_geterrorinfo, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("geterrorinfo", zif_gnupg_geterrorinfo, arginfo_class_gnupg_geterrorinfo, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("clearsignkeys", zif_gnupg_clearsignkeys, arginfo_class_gnupg_clearsignkeys, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("clearsignkeys", zif_gnupg_clearsignkeys, arginfo_class_gnupg_clearsignkeys, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("clearencryptkeys", zif_gnupg_clearencryptkeys, arginfo_class_gnupg_clearencryptkeys, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("clearencryptkeys", zif_gnupg_clearencryptkeys, arginfo_class_gnupg_clearencryptkeys, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("cleardecryptkeys", zif_gnupg_cleardecryptkeys, arginfo_class_gnupg_cleardecryptkeys, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("cleardecryptkeys", zif_gnupg_cleardecryptkeys, arginfo_class_gnupg_cleardecryptkeys, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("setarmor", zif_gnupg_setarmor, arginfo_class_gnupg_setarmor, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("setarmor", zif_gnupg_setarmor, arginfo_class_gnupg_setarmor, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("encrypt", zif_gnupg_encrypt, arginfo_class_gnupg_encrypt, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("encrypt", zif_gnupg_encrypt, arginfo_class_gnupg_encrypt, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("decrypt", zif_gnupg_decrypt, arginfo_class_gnupg_decrypt, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("decrypt", zif_gnupg_decrypt, arginfo_class_gnupg_decrypt, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("export", zif_gnupg_export, arginfo_class_gnupg_export, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("export", zif_gnupg_export, arginfo_class_gnupg_export, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("import", zif_gnupg_import, arginfo_class_gnupg_import, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("import", zif_gnupg_import, arginfo_class_gnupg_import, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("getprotocol", zif_gnupg_getprotocol, arginfo_class_gnupg_getprotocol, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("getprotocol", zif_gnupg_getprotocol, arginfo_class_gnupg_getprotocol, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("setsignmode", zif_gnupg_setsignmode, arginfo_class_gnupg_setsignmode, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("setsignmode", zif_gnupg_setsignmode, arginfo_class_gnupg_setsignmode, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("sign", zif_gnupg_sign, arginfo_class_gnupg_sign, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("sign", zif_gnupg_sign, arginfo_class_gnupg_sign, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("encryptsign", zif_gnupg_encryptsign, arginfo_class_gnupg_encryptsign, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("encryptsign", zif_gnupg_encryptsign, arginfo_class_gnupg_encryptsign, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("decryptverify", zif_gnupg_decryptverify, arginfo_class_gnupg_decryptverify, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("decryptverify", zif_gnupg_decryptverify, arginfo_class_gnupg_decryptverify, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("addsignkey", zif_gnupg_addsignkey, arginfo_class_gnupg_addsignkey, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("addsignkey", zif_gnupg_addsignkey, arginfo_class_gnupg_addsignkey, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("addencryptkey", zif_gnupg_addencryptkey, arginfo_class_gnupg_addencryptkey, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("addencryptkey", zif_gnupg_addencryptkey, arginfo_class_gnupg_addencryptkey, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("adddecryptkey", zif_gnupg_adddecryptkey, arginfo_class_gnupg_adddecryptkey, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("adddecryptkey", zif_gnupg_adddecryptkey, arginfo_class_gnupg_adddecryptkey, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("deletekey", zif_gnupg_deletekey, arginfo_class_gnupg_deletekey, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("deletekey", zif_gnupg_deletekey, arginfo_class_gnupg_deletekey, ZEND_ACC_PUBLIC)
#endif
#if GPGME_VERSION_NUMBER < 0x020000
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("gettrustlist", zif_gnupg_gettrustlist, arginfo_class_gnupg_gettrustlist, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("gettrustlist", zif_gnupg_gettrustlist, arginfo_class_gnupg_gettrustlist, ZEND_ACC_PUBLIC)
#endif
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("listsignatures", zif_gnupg_listsignatures, arginfo_class_gnupg_listsignatures, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("listsignatures", zif_gnupg_listsignatures, arginfo_class_gnupg_listsignatures, ZEND_ACC_PUBLIC)
#endif
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("seterrormode", zif_gnupg_seterrormode, arginfo_class_gnupg_seterrormode, ZEND_ACC_PUBLIC, NULL, NULL)
#else
	ZEND_RAW_FENTRY("seterrormode", zif_gnupg_seterrormode, arginfo_class_gnupg_seterrormode, ZEND_ACC_PUBLIC)
#endif
	ZEND_FE_END
};

static zend_class_entry *register_class_gnupg(void)
{
	zend_class_entry ce, *class_entry;

	INIT_CLASS_ENTRY(ce, "gnupg", class_gnupg_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif

	return class_entry;
}
