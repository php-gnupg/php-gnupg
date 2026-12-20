/*
  +--------------------------------------------------------------------+
  | PECL :: gnupg                                                      |
  +--------------------------------------------------------------------+
  | Redistribution and use in source and binary forms, with or without |
  | modification, are permitted provided that the conditions mentioned |
  | in the accompanying LICENSE file are met.                          |
  +--------------------------------------------------------------------+
  | Copyright (c) 2006, Thilo Raufeisen <traufeisen@php.net>           |
  | Copyright (c) 2013, Jim Jagielski <jimjag@php.net>                 |
  | Copyright (c) 2016, Jakub Zelenka <bukka@php.net>                  |
  +--------------------------------------------------------------------+
*/

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stddef.h>

#include "php.h"
#include "php_ini.h"
#include "zend_interfaces.h"
#include "zend_exceptions.h"
#include "ext/standard/info.h"
#include "php_gnupg.h"

#include "php_gnupg_keylistiterator.h"

static zend_class_entry *gnupg_class_entry;

static zend_object_handlers gnupg_object_handlers;

/* Helper to get object from zend_object */
static inline gnupg_object *gnupg_object_from_zobj(zend_object *obj) {
	return (gnupg_object *)((char *)(obj) - offsetof(gnupg_object, std));
}

#define Z_GNUPG_P(zv) gnupg_object_from_zobj(Z_OBJ_P(zv))

/* {{{ GNUPG_GETOBJ */
#define GNUPG_GETOBJ() \
	zval *this = getThis(); \
	gnupg_object *intern = this ? Z_GNUPG_P(this) : NULL
/* }}} */

/* {{{ php_gnupg_report_error */
static void php_gnupg_report_error(gnupg_object *intern, const char *error)
{
	switch (intern->errormode) {
		case 1:
			php_error_docref(NULL, E_WARNING, "%s", error);
			break;
		case 2:
			zend_throw_exception(zend_ce_exception, error, 0);
			break;
		default:
			intern->errortxt = (char *) error;
	}
}
/* }}} */

/* {{{ GNUPG_ERR */
#define GNUPG_ERR(error) \
	if (intern) { \
		php_gnupg_report_error(intern, error); \
	} else { \
		php_error_docref(NULL, E_WARNING, (char*)error); \
	} \
	do { \
		if (return_value) { \
			RETVAL_FALSE; \
		} \
	} while (0)
/* }}} */

/* {{{ php_gnupg_free_encryptkeys */
static void php_gnupg_free_encryptkeys(gnupg_object *intern)
{
	if (intern) {
		int idx;
		/* loop through all encryptkeys and unref them in the gpgme-lib */
		for (idx = 0; idx < intern->encrypt_size; idx++) {
			gpgme_key_unref(intern->encryptkeys[idx]);
		}
		if (intern->encryptkeys != NULL) {
			efree(intern->encryptkeys);
		}
		intern->encryptkeys = NULL;
		intern->encrypt_size = 0;
	}
}
/* }}} */

/* {{{ php_gnupg_free */
static void php_gnupg_free(gnupg_object *intern)
{
	if (intern) {
		if (intern->ctx) {
			/* clear all signers from the gpgme-lib and finally release it */
			gpgme_signers_clear(intern->ctx);
			gpgme_release(intern->ctx);
			intern->ctx = NULL;
		}
		/* basic cleanup */
		php_gnupg_free_encryptkeys(intern);
		zend_hash_destroy(intern->signkeys);
		FREE_HASHTABLE(intern->signkeys);
		zend_hash_destroy(intern->decryptkeys);
		FREE_HASHTABLE(intern->decryptkeys);
	}
}
/* }}} */

/* {{{ php_gnupg_passphrase_dtor */
static void php_gnupg_passphrase_dtor(zval *zv)
{
	char *passphrase = Z_PTR_P(zv);

	ZEND_SECURE_ZERO(passphrase, strlen(passphrase));
	efree(passphrase);
}
/* }}} */

/* {{{ php_gnupg_assign_ref_stringl */
static void php_gnupg_assign_ref_stringl(zval *zv, const char *str, size_t len)
{
	zval garbage;

	if (str == NULL) {
		str = "";
		len = 0;
	}
#if PHP_VERSION_ID >= 70400
	if (Z_ISREF_P(zv) && ZEND_REF_HAS_TYPE_SOURCES(Z_REF_P(zv))) {
		zend_try_assign_typed_ref_stringl(Z_REF_P(zv), str, len);
		return;
	}
#endif
	ZVAL_DEREF(zv);
	ZVAL_COPY_VALUE(&garbage, zv);
	ZVAL_STRINGL(zv, str, len);
	/* the old value is released last as its destructor can use the variable */
	zval_ptr_dtor(&garbage);
}
/* }}} */

/* {{{ php_gnupg_init */
static void php_gnupg_init(gnupg_object *intern)
{
	/* init the gpgme-lib and set the default values */
	gpgme_ctx_t	ctx = NULL;
	gpgme_error_t err;

	err = gpgme_new(&ctx);
	intern->ctx = ctx;
	intern->encryptkeys = NULL;
	intern->encrypt_size = 0;
	intern->signmode = GPGME_SIG_MODE_CLEAR;
	intern->err = err;
	intern->errortxt = NULL;
	intern->cb_errortxt = NULL;
	intern->errormode = 3;
	ALLOC_HASHTABLE(intern->signkeys);
	zend_hash_init(intern->signkeys, 0, NULL, php_gnupg_passphrase_dtor, 0);
	ALLOC_HASHTABLE(intern->decryptkeys);
	zend_hash_init(intern->decryptkeys, 0, NULL, php_gnupg_passphrase_dtor, 0);
}
/* }}} */

/* set GNUPG_PATH to NULL if not defined */
#ifndef GNUPG_PATH
#define GNUPG_PATH NULL
#endif

/* {{{ php_gnupg_get_string_option */
static int php_gnupg_get_string_option(zval *options, const char *name, size_t name_len, char **value)
{
	zval *pv;

	if (!options || (pv = zend_hash_str_find(Z_ARRVAL_P(options), name, name_len)) == NULL) {
		return 1;
	}
	ZVAL_DEREF(pv);
	if (Z_TYPE_P(pv) != IS_STRING) {
		zend_throw_exception_ex(zend_ce_exception, 0, "Option %s must be a string", name);
		return 0;
	}
	*value = Z_STRVAL_P(pv);

	return 1;
}
/* }}} */

/* {{{ php_gnupg_set_engine_info
 * sets engine info from the file_name and home_dir options, returns 0 and throws exception on failure
 */
int php_gnupg_set_engine_info(gpgme_ctx_t ctx, zval *options)
{
	char *file_name = GNUPG_PATH;
	char *home_dir = NULL;

	if (!php_gnupg_get_string_option(options, "file_name", sizeof("file_name") - 1, &file_name)
			|| !php_gnupg_get_string_option(options, "home_dir", sizeof("home_dir") - 1, &home_dir)) {
		return 0;
	}

	if (file_name != NULL || home_dir != NULL) {
		if (gpgme_ctx_set_engine_info(ctx, GPGME_PROTOCOL_OpenPGP, file_name, home_dir) != GPG_ERR_NO_ERROR) {
			zend_throw_exception(zend_ce_exception, (char*) "Setting engine info failed", 0);
			return 0;
		}
	}

	return 1;
}
/* }}} */

/* {{{ php_gnupg_make */
static void php_gnupg_make(gnupg_object *intern, zval *options)
{
	gpgme_ctx_t	ctx = intern->ctx;

	if (ctx == NULL) {
		zend_throw_exception_ex(zend_ce_exception, 0,
				"Creating gpgme context failed: %s", gpgme_strerror(intern->err));
		return;
	}

	php_gnupg_set_engine_info(ctx, options);
	gpgme_set_armor(ctx, 1);
	gpgme_set_pinentry_mode(ctx, GPGME_PINENTRY_MODE_LOOPBACK);
}
/* }}} */

/* {{{ free gnupg object */
static void gnupg_object_free(zend_object *object)
{
	gnupg_object *intern = gnupg_object_from_zobj(object);

	php_gnupg_free(intern);

	zend_object_std_dtor(&intern->std);
}
/* }}} */

/* {{{ create_ex gnupg object */
static zend_object *gnupg_object_create_ex(zend_class_entry *class_type, int init_props)
{
	gnupg_object *intern;

	intern = ecalloc(1, sizeof(gnupg_object) + zend_object_properties_size(class_type));

	zend_object_std_init(&intern->std, class_type);
	if (init_props) {
		object_properties_init(&intern->std, class_type);
	}

	php_gnupg_init(intern);

	intern->std.handlers = &gnupg_object_handlers;

	return &intern->std;
}
/* }}} */

/* {{{ create gnupg object */
static zend_object *gnupg_object_create(zend_class_entry *class_type)
{
	return gnupg_object_create_ex(class_type, 1);
}
/* }}} */

#if PHP_VERSION_ID >= 80000
#include "gnupg_arginfo.h"
#else
#include "gnupg_legacy_arginfo.h"
#endif

/* {{{ gnupg_module_entry
 */
zend_module_entry gnupg_module_entry = {
	STANDARD_MODULE_HEADER,
	"gnupg",
	ext_functions,
	PHP_MINIT(gnupg),
	PHP_MSHUTDOWN(gnupg),
	NULL,
	NULL,
	PHP_MINFO(gnupg),
	PHP_GNUPG_VERSION,
	STANDARD_MODULE_PROPERTIES
};
/* }}} */

#ifdef COMPILE_DL_GNUPG
ZEND_GET_MODULE(gnupg)
#endif

/* {{{ php_gnupg_do */
static zend_always_inline int php_gnupg_do(gnupg_object *intern, gpgme_error_t err)
{
	intern->err = err;
	/* report the error recorded by the passphrase callback */
	if (intern->cb_errortxt) {
		const char *cb_errortxt = intern->cb_errortxt;

		intern->cb_errortxt = NULL;
		php_gnupg_report_error(intern, cb_errortxt);
	}

	return err == GPG_ERR_NO_ERROR;
}
/* }}} */

#define PHP_GNUPG_DO(_action) php_gnupg_do(intern, _action)

#define PHP_GNUPG_VERSION_BUF_SIZE 64

#define PHP_GNUPG_SET_CLASS_CONST(_name, _value) \
	zend_declare_class_constant_long(gnupg_class_entry, \
		_name, sizeof(_name) - 1, _value)

#define PHP_GNUPG_REG_CONST(_name, _value) \
	REGISTER_LONG_CONSTANT(_name,  _value, CONST_CS | CONST_PERSISTENT);

#define PHP_GNUPG_REG_CONST_STR(_name, _value) \
	REGISTER_STRING_CONSTANT(_name,  _value, CONST_CS | CONST_PERSISTENT);

/* {{{ PHP_MINIT_FUNCTION
 */
PHP_MINIT_FUNCTION(gnupg)
{
	char php_gpgme_version[PHP_GNUPG_VERSION_BUF_SIZE];

	/* init class */
	gnupg_class_entry = register_class_gnupg();
	gnupg_class_entry->create_object = gnupg_object_create;
#if PHP_VERSION_ID < 80100
	/* not serializable flag is used by the generated class registration since PHP 8.1 */
	gnupg_class_entry->serialize = zend_class_serialize_deny;
	gnupg_class_entry->unserialize = zend_class_unserialize_deny;
#endif

	memcpy(&gnupg_object_handlers, zend_get_std_object_handlers(), sizeof(zend_object_handlers));
	gnupg_object_handlers.offset = offsetof(gnupg_object, std);
	gnupg_object_handlers.free_obj = gnupg_object_free;
	gnupg_object_handlers.clone_obj = NULL;

	if (SUCCESS != gnupg_keylistiterator_init(type, module_number)) {
		return FAILURE;
	}

	PHP_GNUPG_SET_CLASS_CONST("SIG_MODE_NORMAL",    GPGME_SIG_MODE_NORMAL);
	PHP_GNUPG_SET_CLASS_CONST("SIG_MODE_DETACH",    GPGME_SIG_MODE_DETACH);
	PHP_GNUPG_SET_CLASS_CONST("SIG_MODE_CLEAR",     GPGME_SIG_MODE_CLEAR);
	PHP_GNUPG_SET_CLASS_CONST("VALIDITY_UNKNOWN",   GPGME_VALIDITY_UNKNOWN);
	PHP_GNUPG_SET_CLASS_CONST("VALIDITY_UNDEFINED", GPGME_VALIDITY_UNDEFINED);
	PHP_GNUPG_SET_CLASS_CONST("VALIDITY_NEVER",     GPGME_VALIDITY_NEVER);
	PHP_GNUPG_SET_CLASS_CONST("VALIDITY_MARGINAL",  GPGME_VALIDITY_MARGINAL);
	PHP_GNUPG_SET_CLASS_CONST("VALIDITY_FULL",      GPGME_VALIDITY_FULL);
	PHP_GNUPG_SET_CLASS_CONST("VALIDITY_ULTIMATE",  GPGME_VALIDITY_ULTIMATE);
	PHP_GNUPG_SET_CLASS_CONST("PROTOCOL_OpenPGP",   GPGME_PROTOCOL_OpenPGP);
	PHP_GNUPG_SET_CLASS_CONST("PROTOCOL_CMS",       GPGME_PROTOCOL_CMS);
	PHP_GNUPG_SET_CLASS_CONST("SIGSUM_VALID",       GPGME_SIGSUM_VALID);
	PHP_GNUPG_SET_CLASS_CONST("SIGSUM_GREEN",       GPGME_SIGSUM_GREEN);
	PHP_GNUPG_SET_CLASS_CONST("SIGSUM_RED",         GPGME_SIGSUM_RED);
	PHP_GNUPG_SET_CLASS_CONST("SIGSUM_KEY_REVOKED", GPGME_SIGSUM_KEY_REVOKED);
	PHP_GNUPG_SET_CLASS_CONST("SIGSUM_KEY_EXPIRED", GPGME_SIGSUM_KEY_EXPIRED);
	PHP_GNUPG_SET_CLASS_CONST("SIGSUM_SIG_EXPIRED", GPGME_SIGSUM_SIG_EXPIRED);
	PHP_GNUPG_SET_CLASS_CONST("SIGSUM_KEY_MISSING", GPGME_SIGSUM_KEY_MISSING);
	PHP_GNUPG_SET_CLASS_CONST("SIGSUM_CRL_MISSING", GPGME_SIGSUM_CRL_MISSING);
	PHP_GNUPG_SET_CLASS_CONST("SIGSUM_CRL_TOO_OLD", GPGME_SIGSUM_CRL_TOO_OLD);
	PHP_GNUPG_SET_CLASS_CONST("SIGSUM_BAD_POLICY",  GPGME_SIGSUM_BAD_POLICY);
	PHP_GNUPG_SET_CLASS_CONST("SIGSUM_SYS_ERROR",   GPGME_SIGSUM_SYS_ERROR);
	PHP_GNUPG_SET_CLASS_CONST("ERROR_WARNING",      1);
	PHP_GNUPG_SET_CLASS_CONST("ERROR_EXCEPTION",    2);
	PHP_GNUPG_SET_CLASS_CONST("ERROR_SILENT",       3);
	PHP_GNUPG_SET_CLASS_CONST("PK_RSA",             GPGME_PK_RSA);
	PHP_GNUPG_SET_CLASS_CONST("PK_RSA_E",           GPGME_PK_RSA_E);
	PHP_GNUPG_SET_CLASS_CONST("PK_RSA_S",           GPGME_PK_RSA_S);
	PHP_GNUPG_SET_CLASS_CONST("PK_DSA",             GPGME_PK_DSA);
	PHP_GNUPG_SET_CLASS_CONST("PK_ELG",             GPGME_PK_ELG);
	PHP_GNUPG_SET_CLASS_CONST("PK_ELG_E",           GPGME_PK_ELG_E);
	PHP_GNUPG_SET_CLASS_CONST("PK_ECC",             GPGME_PK_ECC);
	PHP_GNUPG_SET_CLASS_CONST("PK_ECDSA",           GPGME_PK_ECDSA);
	PHP_GNUPG_SET_CLASS_CONST("PK_ECDH",            GPGME_PK_ECDH);
	PHP_GNUPG_SET_CLASS_CONST("PK_EDDSA",           GPGME_PK_EDDSA);
#if GPGME_VERSION_NUMBER >= 0x011801  /* GPGME >= 1.24.1 */
	PHP_GNUPG_SET_CLASS_CONST("PK_KYBER",           GPGME_PK_KYBER);
#endif /* gpgme >= 1.24.1 */
#if GPGME_VERSION_NUMBER >= 0x020300  /* GPGME >= 2.3.0 */
	PHP_GNUPG_SET_CLASS_CONST("PK_DLTHM",           GPGME_PK_DLTHM);
	PHP_GNUPG_SET_CLASS_CONST("PK_MLKEM",           GPGME_PK_MLKEM);
	PHP_GNUPG_SET_CLASS_CONST("PK_MLDSA",           GPGME_PK_MLDSA);
#endif /* gpgme >= 2.3.0 */

	PHP_GNUPG_REG_CONST("GNUPG_SIG_MODE_NORMAL",    GPGME_SIG_MODE_NORMAL);
	PHP_GNUPG_REG_CONST("GNUPG_SIG_MODE_DETACH",    GPGME_SIG_MODE_DETACH);
	PHP_GNUPG_REG_CONST("GNUPG_SIG_MODE_CLEAR",     GPGME_SIG_MODE_CLEAR);
	PHP_GNUPG_REG_CONST("GNUPG_VALIDITY_UNKNOWN",   GPGME_VALIDITY_UNKNOWN);
	PHP_GNUPG_REG_CONST("GNUPG_VALIDITY_UNDEFINED", GPGME_VALIDITY_UNDEFINED);
	PHP_GNUPG_REG_CONST("GNUPG_VALIDITY_NEVER",     GPGME_VALIDITY_NEVER);
	PHP_GNUPG_REG_CONST("GNUPG_VALIDITY_MARGINAL",  GPGME_VALIDITY_MARGINAL);
	PHP_GNUPG_REG_CONST("GNUPG_VALIDITY_FULL",      GPGME_VALIDITY_FULL);
	PHP_GNUPG_REG_CONST("GNUPG_VALIDITY_ULTIMATE",  GPGME_VALIDITY_ULTIMATE);
	PHP_GNUPG_REG_CONST("GNUPG_PROTOCOL_OpenPGP",   GPGME_PROTOCOL_OpenPGP);
	PHP_GNUPG_REG_CONST("GNUPG_PROTOCOL_CMS",       GPGME_PROTOCOL_CMS);
	PHP_GNUPG_REG_CONST("GNUPG_SIGSUM_VALID",       GPGME_SIGSUM_VALID);
	PHP_GNUPG_REG_CONST("GNUPG_SIGSUM_GREEN",       GPGME_SIGSUM_GREEN);
	PHP_GNUPG_REG_CONST("GNUPG_SIGSUM_RED",         GPGME_SIGSUM_RED);
	PHP_GNUPG_REG_CONST("GNUPG_SIGSUM_KEY_REVOKED", GPGME_SIGSUM_KEY_REVOKED);
	PHP_GNUPG_REG_CONST("GNUPG_SIGSUM_KEY_EXPIRED", GPGME_SIGSUM_KEY_EXPIRED);
	PHP_GNUPG_REG_CONST("GNUPG_SIGSUM_SIG_EXPIRED", GPGME_SIGSUM_SIG_EXPIRED);
	PHP_GNUPG_REG_CONST("GNUPG_SIGSUM_KEY_MISSING", GPGME_SIGSUM_KEY_MISSING);
	PHP_GNUPG_REG_CONST("GNUPG_SIGSUM_CRL_MISSING", GPGME_SIGSUM_CRL_MISSING);
	PHP_GNUPG_REG_CONST("GNUPG_SIGSUM_CRL_TOO_OLD", GPGME_SIGSUM_CRL_TOO_OLD);
	PHP_GNUPG_REG_CONST("GNUPG_SIGSUM_BAD_POLICY",  GPGME_SIGSUM_BAD_POLICY);
	PHP_GNUPG_REG_CONST("GNUPG_SIGSUM_SYS_ERROR",   GPGME_SIGSUM_SYS_ERROR);
	PHP_GNUPG_REG_CONST("GNUPG_ERROR_WARNING",      1);
	PHP_GNUPG_REG_CONST("GNUPG_ERROR_EXCEPTION",    2);
	PHP_GNUPG_REG_CONST("GNUPG_ERROR_SILENT",       3);
	PHP_GNUPG_REG_CONST("GNUPG_PK_RSA",             GPGME_PK_RSA);
	PHP_GNUPG_REG_CONST("GNUPG_PK_RSA_E",           GPGME_PK_RSA_E);
	PHP_GNUPG_REG_CONST("GNUPG_PK_RSA_S",           GPGME_PK_RSA_S);
	PHP_GNUPG_REG_CONST("GNUPG_PK_DSA",             GPGME_PK_DSA);
	PHP_GNUPG_REG_CONST("GNUPG_PK_ELG",             GPGME_PK_ELG);
	PHP_GNUPG_REG_CONST("GNUPG_PK_ELG_E",           GPGME_PK_ELG_E);
	PHP_GNUPG_REG_CONST("GNUPG_PK_ECC",             GPGME_PK_ECC);
	PHP_GNUPG_REG_CONST("GNUPG_PK_ECDSA",           GPGME_PK_ECDSA);
	PHP_GNUPG_REG_CONST("GNUPG_PK_ECDH",            GPGME_PK_ECDH);
	PHP_GNUPG_REG_CONST("GNUPG_PK_EDDSA",           GPGME_PK_EDDSA);
#if GPGME_VERSION_NUMBER >= 0x011801  /* GPGME >= 1.24.1 */
	PHP_GNUPG_REG_CONST("GNUPG_PK_KYBER",           GPGME_PK_KYBER);
#endif /* gpgme >= 1.24.1 */
#if GPGME_VERSION_NUMBER >= 0x020300  /* GPGME >= 2.3.0 */
	PHP_GNUPG_REG_CONST("GNUPG_PK_DLTHM",           GPGME_PK_DLTHM);
	PHP_GNUPG_REG_CONST("GNUPG_PK_MLKEM",           GPGME_PK_MLKEM);
	PHP_GNUPG_REG_CONST("GNUPG_PK_MLDSA",           GPGME_PK_MLDSA);
#endif /* gpgme >= 2.3.0 */

	/* init gpgme subsystems and set the returned version to the constant */
	strncpy(php_gpgme_version, gpgme_check_version(NULL), PHP_GNUPG_VERSION_BUF_SIZE);
	php_gpgme_version[PHP_GNUPG_VERSION_BUF_SIZE - 1] = '\0';
	PHP_GNUPG_REG_CONST_STR("GNUPG_GPGME_VERSION", php_gpgme_version);

	return SUCCESS;
}
/* }}} */

/* {{{ PHP_MSHUTDOWN_FUNCTION
 */
PHP_MSHUTDOWN_FUNCTION(gnupg)
{
	return SUCCESS;
}
/* }}} */

/* {{{ PHP_MINFO_FUNCTION
 */
PHP_MINFO_FUNCTION(gnupg)
{
	const char *php_gpgme_version = gpgme_check_version(NULL);

	php_info_print_table_start();
	php_info_print_table_header(2, "gnupg support", "enabled");
	php_info_print_table_row(2, "GPGme Version", php_gpgme_version);
	php_info_print_table_row(2, "Extension Version", PHP_GNUPG_VERSION);
	php_info_print_table_end();
}
/* }}} */

/* {{{ php_gnupg_passphrase_cb_error */
static gpgme_error_t php_gnupg_passphrase_cb_error(gnupg_object *intern, const char *error)
{
	/* the error is reported after the operation as the reporting can run user code */
	intern->cb_errortxt = error;

	return 1;
}
/* }}} */

/* {{{ php_gnupg_write_passphrase */
static int php_gnupg_write_passphrase(int fd, const char *passphrase)
{
	/* only the first line is written as gpg would use the rest for its next request */
	return gpgme_io_writen(fd, passphrase, strcspn(passphrase, "\n")) == 0
			&& gpgme_io_writen(fd, "\n", 1) == 0;
}
/* }}} */

/* {{{ passphrase_cb */
gpgme_error_t passphrase_cb(
		void *hook, const char *uid_hint, const char *passphrase_info,
		int last_was_bad, int fd)
{
	char uid[17];
	int idx;
	char *passphrase = NULL;
	gnupg_object *intern = hook;

	if (last_was_bad) {
		return php_gnupg_passphrase_cb_error(intern, "Incorrent passphrase");
	}
	if (uid_hint == NULL) {
		return php_gnupg_passphrase_cb_error(intern, "No user ID hint");
	}
	for (idx=0; idx < 16 && uid_hint[idx] != '\0'; idx++) {
		uid[idx] = uid_hint[idx];
	}
	uid[idx] = '\0';

	passphrase = zend_hash_str_find_ptr(intern->signkeys, (char *)uid, strlen((char *)uid));
	if (!passphrase) {
		return php_gnupg_passphrase_cb_error(intern, "no passphrase set");
	}

	if (php_gnupg_write_passphrase(fd, passphrase)) {
		return 0;
	}
	return php_gnupg_passphrase_cb_error(intern, "write failed");
}
/* }}} */

/* {{{ passphrase_decrypt_cb */
gpgme_error_t passphrase_decrypt_cb (
		void *hook,
		const char *uid_hint, const char *passphrase_info,
		int last_was_bad, int fd)
{
	char uid[17];
	int idx;
	char *passphrase = NULL;
	gnupg_object *intern = hook;

	if (last_was_bad) {
		return php_gnupg_passphrase_cb_error(intern, "Incorrent passphrase");
	}
	if (uid_hint == NULL) {
		return php_gnupg_passphrase_cb_error(intern, "No user ID hint");
	}
	for (idx=0; idx < 16 && uid_hint[idx] != '\0'; idx++) {
		uid[idx] = uid_hint[idx];
	}
	uid[idx] = '\0';

	passphrase = zend_hash_str_find_ptr(intern->decryptkeys, (char *)uid, strlen((char *)uid));
	if (!passphrase) {
		/* If the requested key is not in decryptkeys, ignore it and return success. It then tries
		 * to call callback for the next key if the message was encrypted with more than one key. */
		passphrase = "";
	}

	if (php_gnupg_write_passphrase(fd, passphrase)) {
		return 0;
	}
	return php_gnupg_passphrase_cb_error(intern, "write failed");
}
/* }}} */

/* {{{ gnupg_fetchsignatures */
int gnupg_fetchsignatures(gpgme_signature_t gpgme_signatures, zval *main_arr)
{
	zval sig_arr;

	array_init(main_arr);
	while (gpgme_signatures) {
		array_init(&sig_arr);
		add_assoc_string(&sig_arr, "fingerprint", gpgme_signatures->fpr);
		add_assoc_long(&sig_arr, "validity", gpgme_signatures->validity);
		add_assoc_long(&sig_arr, "timestamp", gpgme_signatures->timestamp);
		add_assoc_long(&sig_arr, "status", gpgme_signatures->status);
		add_assoc_long(&sig_arr, "summary", gpgme_signatures->summary);

		add_next_index_zval(main_arr, &sig_arr);

		gpgme_signatures = gpgme_signatures->next;
	}
	return 1;
}
/* }}} */

/* {{{ proto gnupg::__construct(array options = NULL)
 * construct gnupg object
*/
PHP_METHOD(gnupg, __construct)
{
	zval *options = NULL;
	gnupg_object *intern;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "|a", &options) == FAILURE) {
		return;
	}

	intern = Z_GNUPG_P(getThis());
	php_gnupg_make(intern, options);
}
/* }}} */

/* {{{ proto object gnupg_init(array options = NULL)
 * inits gnupg and returns an object
*/
PHP_FUNCTION(gnupg_init)
{
	zval *options = NULL;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "|a", &options) == FAILURE) {
		return;
	}

	object_init_ex(return_value, gnupg_class_entry);
	gnupg_object *intern = Z_GNUPG_P(return_value);
	php_gnupg_make(intern, options);
}
/* }}} */

/* {{{ proto bool gnupg_setarmor(int armor)
 * turn on/off armor mode
 * 0 = off
 * >0 = on
 * */
PHP_FUNCTION(gnupg_setarmor)
{
	zval *object = NULL;
	zend_long armor;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "l", &armor) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Ol", &object, gnupg_class_entry, &armor) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	if (armor > 1) {
		armor = 1; /*just to make sure */
	}

	gpgme_set_armor(intern->ctx, armor);
	RETURN_TRUE;
}
/* }}} */

/* {{{ proto bool gnupg_seterrormode(int errormode) */
PHP_FUNCTION(gnupg_seterrormode)
{
	zval *object = NULL;
	zend_long errormode;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "l", &errormode) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Ol", &object, gnupg_class_entry, &errormode) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	switch (errormode) {
		case 1:		/* warning */
		case 3:		/* silent */
			intern->errormode = errormode;
			break;
		case 2:		/* exception */
			intern->errormode = errormode;
			break;
		default:
			GNUPG_ERR("invalid errormode");
			return;
	}
	RETURN_TRUE;
}
/* }}} */

/* {{{ proto bool gnupg_setsignmode(int signmode)
 * sets the mode for signing operations
 */
PHP_FUNCTION(gnupg_setsignmode)
{
	zval *object = NULL;
	zend_long signmode;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "l", &signmode) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Ol", &object, gnupg_class_entry, &signmode) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	switch (signmode) {
		case GPGME_SIG_MODE_NORMAL:
		case GPGME_SIG_MODE_DETACH:
		case GPGME_SIG_MODE_CLEAR:
			intern->signmode = signmode;
			RETVAL_TRUE;
			break;
		default:
			GNUPG_ERR("invalid signmode");
			break;
	}
}
/* }}} */

/* {{{ proto array gnupg_getengineinfo(void)
 * returns the engine info
 */
PHP_FUNCTION(gnupg_getengineinfo)
{
	zval *object = NULL;
	gpgme_engine_info_t info;
	GNUPG_GETOBJ();

	if (!this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "O", &object, gnupg_class_entry) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	info = gpgme_ctx_get_engine_info(intern->ctx);

	array_init(return_value);
	add_assoc_long(return_value, "protocol", info->protocol);
	add_assoc_string(return_value, "file_name", info->file_name);
	add_assoc_string(return_value, "home_dir", info->home_dir ? info->home_dir : "");
}
/* }}} */

/* {{{ proto string gnupg_geterror(void)
 * returns the last errormessage
 */
PHP_FUNCTION(gnupg_geterror)
{
	zval *object = NULL;
	GNUPG_GETOBJ();

	if (!this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "O", &object, gnupg_class_entry) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}
	if (!intern->errortxt) {
		RETURN_FALSE;
	} else {
		RETURN_STRING(intern->errortxt);
	}
}
/* }}} */

/* {{{ proto string gnupg_geterrorinfo(void)
 * returns the last error info array
 */
PHP_FUNCTION(gnupg_geterrorinfo)
{
	zval *object = NULL;
	GNUPG_GETOBJ();

	if (!this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "O", &object, gnupg_class_entry) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	array_init(return_value);
	if (intern->errortxt) {
		add_assoc_string(return_value, "generic_message", intern->errortxt);
	} else {
		add_assoc_bool(return_value, "generic_message", 0);
	}
	add_assoc_long(return_value, "gpgme_code", intern->err);
	add_assoc_string(return_value, "gpgme_source", (char *) gpgme_strsource(intern->err));
	add_assoc_string(return_value, "gpgme_message", (char *) gpgme_strerror(intern->err));
}
/* }}} */

/* {{{ proto int gnupg_getprotocol(void)
 * returns the currently used pgp-protocol.
 * atm only OpenPGP is supported
 */
PHP_FUNCTION(gnupg_getprotocol)
{
	zval *object = NULL;
	zval *this = getThis();

	if (!this && zend_parse_parameters(ZEND_NUM_ARGS(), "O", &object, gnupg_class_entry) == FAILURE) {
		return;
	}

	RETURN_LONG(GPGME_PROTOCOL_OpenPGP);
}
/* }}} */

/* {{{ proto array gnupg_keyinfo(string pattern, bool secret_only = false)
 * returns an array with informations about all keys, that matches
 * the given pattern
 */
PHP_FUNCTION(gnupg_keyinfo)
{
	zval *object = NULL;
	char *searchkey = NULL;
	size_t searchkey_len;
	zval subarr, userid, userids, subkey, subkeys;
	gpgme_key_t gpgme_key;
	gpgme_subkey_t gpgme_subkey;
	gpgme_user_id_t gpgme_userid;
	const char *algo_name;
	char *algo_string;
	zend_bool secret_only = 0;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "s|b",
				&searchkey, &searchkey_len, &secret_only) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Os|b",
				&object, gnupg_class_entry, &searchkey, &searchkey_len, &secret_only) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	if (!PHP_GNUPG_DO(gpgme_op_keylist_start(intern->ctx, searchkey, secret_only))) {
		GNUPG_ERR("could not init keylist");
		return;
	}

	array_init(return_value);

	while (PHP_GNUPG_DO(gpgme_op_keylist_next(intern->ctx, &gpgme_key))) {
		array_init(&subarr);
		array_init(&subkeys);
		array_init(&userids);

		add_assoc_bool(&subarr, "disabled", gpgme_key->disabled);
		add_assoc_bool(&subarr, "expired", gpgme_key->expired);
		add_assoc_bool(&subarr, "revoked", gpgme_key->revoked);
		add_assoc_bool(&subarr, "is_secret", gpgme_key->secret);
		add_assoc_bool(&subarr, "can_sign", gpgme_key->can_sign);
		add_assoc_bool(&subarr, "can_encrypt", gpgme_key->can_encrypt);

		gpgme_userid = gpgme_key->uids;
		while (gpgme_userid) {
			array_init(&userid);

			add_assoc_string(&userid, "name", gpgme_userid->name);
			add_assoc_string(&userid, "comment", gpgme_userid->comment);
			add_assoc_string(&userid, "email", gpgme_userid->email);
			add_assoc_string(&userid, "uid", gpgme_userid->uid);

			add_assoc_bool(&userid, "revoked", gpgme_userid->revoked);
			add_assoc_bool(&userid, "invalid", gpgme_userid->invalid);

			add_next_index_zval(&userids, &userid);
			gpgme_userid = gpgme_userid->next;
		}

		add_assoc_zval(&subarr, "uids", &userids);

		gpgme_subkey = gpgme_key->subkeys;
		while (gpgme_subkey) {
			array_init(&subkey);

			if (gpgme_subkey->fpr) {
				add_assoc_string(&subkey, "fingerprint", gpgme_subkey->fpr);
			}

			add_assoc_string(&subkey, "keyid", gpgme_subkey->keyid);
			add_assoc_long(&subkey, "timestamp", gpgme_subkey->timestamp);
			add_assoc_long(&subkey, "expires", gpgme_subkey->expires);
			add_assoc_bool(&subkey, "is_secret", gpgme_subkey->secret);
			add_assoc_bool(&subkey, "invalid", gpgme_subkey->invalid);
			add_assoc_bool(&subkey, "can_encrypt", gpgme_subkey->can_encrypt);
			add_assoc_bool(&subkey, "can_sign", gpgme_subkey->can_sign);
			add_assoc_bool(&subkey, "disabled", gpgme_subkey->disabled);
			add_assoc_bool(&subkey, "expired", gpgme_subkey->expired);
			add_assoc_bool(&subkey, "revoked", gpgme_subkey->revoked);
			add_assoc_bool(&subkey, "can_certify", gpgme_subkey->can_certify);
			add_assoc_bool(&subkey, "can_authenticate", gpgme_subkey->can_authenticate);
			add_assoc_bool(&subkey, "is_qualified", gpgme_subkey->is_qualified);
			add_assoc_bool(&subkey, "is_de_vs", gpgme_subkey->is_de_vs);
			add_assoc_long(&subkey, "pubkey_algo", gpgme_subkey->pubkey_algo);
			algo_name = gpgme_pubkey_algo_name(gpgme_subkey->pubkey_algo);
			if (algo_name) {
				add_assoc_string(&subkey, "pubkey_algo_name", (char *) algo_name);
			}
			algo_string = gpgme_pubkey_algo_string(gpgme_subkey);
			if (algo_string) {
				add_assoc_string(&subkey, "pubkey_algo_string", algo_string);
				gpgme_free(algo_string);
			}
			add_assoc_long(&subkey, "length", gpgme_subkey->length);
			if (gpgme_subkey->keygrip) {
				add_assoc_string(&subkey, "keygrip", gpgme_subkey->keygrip);
			}
			add_assoc_bool(&subkey, "is_cardkey", gpgme_subkey->is_cardkey);
			if (gpgme_subkey->card_number) {
				add_assoc_string(&subkey, "card_number", gpgme_subkey->card_number);
			}
			if (gpgme_subkey->curve) {
				add_assoc_string(&subkey, "curve", gpgme_subkey->curve);
			}

			add_next_index_zval(&subkeys, &subkey);
			gpgme_subkey = gpgme_subkey->next;
		}

		add_assoc_zval(&subarr, "subkeys", &subkeys);

		add_next_index_zval(return_value, &subarr);
		gpgme_key_unref(gpgme_key);
	}
	if (gpgme_err_code(intern->err) != GPG_ERR_EOF) {
		zval_ptr_dtor(return_value);
		RETVAL_FALSE;
		GNUPG_ERR("could not list keys");
		return;
	}
	intern->err = GPG_ERR_NO_ERROR;
}
/* }}} */

/* {{{ proto bool gnupg_addsignkey(string key) */
PHP_FUNCTION(gnupg_addsignkey)
{
	zval *object = NULL;
	char *key_id = NULL;
	size_t key_id_len;
	char *passphrase = NULL;
	size_t passphrase_len;
	gpgme_key_t gpgme_key;
	gpgme_subkey_t gpgme_subkey;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "s|s!",
				&key_id, &key_id_len, &passphrase, &passphrase_len) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Os|s!",
				&object, gnupg_class_entry, &key_id, &key_id_len, &passphrase, &passphrase_len) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	if (passphrase && strlen(passphrase) != passphrase_len) {
		GNUPG_ERR("passphrase must not contain null bytes");
		return;
	}
	if (!PHP_GNUPG_DO(gpgme_get_key(intern->ctx, key_id, &gpgme_key, 1))) {
		GNUPG_ERR("get_key failed");
		return;
	}
	if (passphrase) {
		gpgme_subkey = gpgme_key->subkeys;
		while (gpgme_subkey) {
			if (gpgme_subkey->can_sign == 1) {
				/* the passphrase has to be copied as it is used after this call returns */
				zend_hash_str_update_ptr(intern->signkeys, gpgme_subkey->keyid, strlen(gpgme_subkey->keyid),
						estrndup(passphrase, passphrase_len));
			}
			gpgme_subkey = gpgme_subkey->next;
		}
	}
	if (!PHP_GNUPG_DO(gpgme_signers_add(intern->ctx, gpgme_key))) {
		GNUPG_ERR("could not add signer");
	} else {
		RETVAL_TRUE;
	}
	gpgme_key_unref(gpgme_key);
}
/* }}} */

/* {{{ proto bool gnupg_adddecryptkey(string key) */
PHP_FUNCTION(gnupg_adddecryptkey)
{
	zval *object = NULL;
	char *key_id = NULL;
	size_t key_id_len;
	char *passphrase = NULL;
	size_t passphrase_len;
	gpgme_key_t gpgme_key;
	gpgme_subkey_t gpgme_subkey;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "ss",
				&key_id, &key_id_len, &passphrase, &passphrase_len) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Oss",
				&object, gnupg_class_entry, &key_id, &key_id_len, &passphrase, &passphrase_len) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	if (strlen(passphrase) != passphrase_len) {
		GNUPG_ERR("passphrase must not contain null bytes");
		return;
	}
	if (!PHP_GNUPG_DO(gpgme_get_key(intern->ctx, key_id, &gpgme_key, 1))) {
		GNUPG_ERR("get_key failed");
		return;
	}
	gpgme_subkey = gpgme_key->subkeys;
	while (gpgme_subkey) {
		if (gpgme_subkey->secret == 1) {
			/* the passphrase has to be copied as it is used after this call returns */
			zend_hash_str_update_ptr(intern->decryptkeys, gpgme_subkey->keyid, strlen(gpgme_subkey->keyid),
					estrndup(passphrase, passphrase_len));
		}
		gpgme_subkey = gpgme_subkey->next;
	}
	gpgme_key_unref(gpgme_key);
	RETURN_TRUE;
}
/* }}} */

/* {{{ proto bool gnupg_addencryptkey(string key) */
PHP_FUNCTION(gnupg_addencryptkey)
{
	zval *object = NULL;
	char *key_id = NULL;
	size_t key_id_len;
	gpgme_key_t gpgme_key = NULL;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
				&key_id, &key_id_len) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Os",
				&object, gnupg_class_entry, &key_id, &key_id_len) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	if (!PHP_GNUPG_DO(gpgme_get_key(intern->ctx, key_id, &gpgme_key, 0))) {
		GNUPG_ERR("get_key failed");
		RETURN_FALSE;
	}

	/* one more element is needed for the terminating NULL */
	intern->encryptkeys = safe_erealloc(
			intern->encryptkeys, (size_t) intern->encrypt_size + 2, sizeof(*intern->encryptkeys), 0);
	intern->encryptkeys[intern->encrypt_size] = gpgme_key;
	intern->encrypt_size++;
	intern->encryptkeys[intern->encrypt_size] = NULL;
	RETURN_TRUE;
}
/* }}} */

/* {{{ proto bool gnupg_clearsignerkeys(void)
 * removes all keys which are set for signing
 */
PHP_FUNCTION(gnupg_clearsignkeys)
{
	zval *object = NULL;
	GNUPG_GETOBJ();

	if (!this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "O", &object, gnupg_class_entry) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	gpgme_signers_clear(intern->ctx);
	zend_hash_clean(intern->signkeys);
	RETURN_TRUE;
}
/* }}} */

/* {{{ proto bool gnupg_clearencryptkeys(void)
 * removes all keys which are set for encryption
 */
PHP_FUNCTION(gnupg_clearencryptkeys)
{
	zval *object = NULL;
	GNUPG_GETOBJ();

	if (!this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "O", &object, gnupg_class_entry) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}
	php_gnupg_free_encryptkeys(intern);

	RETURN_TRUE;
}
/* }}} */

/* {{{ proto bool gnupg_clearsignerkeys(void)
 * removes all keys which are set for signing
 */
PHP_FUNCTION(gnupg_cleardecryptkeys)
{
	zval *object = NULL;
	GNUPG_GETOBJ();

	if (!this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "O", &object, gnupg_class_entry) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	zend_hash_clean(intern->decryptkeys);
	RETURN_TRUE;
}
/* }}} */

/* {{{ proto string gnupg_sign(string text)
 * signs the given test with the key, which was set with setsignerkey before
 * and returns the signed text
 * the signmode depends on gnupg_setsignmode
 */
PHP_FUNCTION(gnupg_sign)
{
	zval *object = NULL;
	char *value = NULL;
	size_t value_len;
	char *userret;
	size_t ret_size;
	gpgme_data_t in, out;
	gpgme_sign_result_t result;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
				&value, &value_len) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Os",
				&object, gnupg_class_entry, &value, &value_len) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	gpgme_set_passphrase_cb(intern->ctx, passphrase_cb, intern);
	if (!PHP_GNUPG_DO(gpgme_data_new_from_mem(&in, value, value_len, 0))) {
		GNUPG_ERR("could not create in-data buffer");
		return;
	}
	if (!PHP_GNUPG_DO(gpgme_data_new(&out))) {
		GNUPG_ERR("could not create out-data buffer");
		gpgme_data_release(in);
		return;
	}
	if (!PHP_GNUPG_DO(gpgme_op_sign(intern->ctx, in, out, intern->signmode))) {
		if (!intern->errortxt) {
			GNUPG_ERR("data signing failed");
		}
		gpgme_data_release(in);
		gpgme_data_release(out);
		RETVAL_FALSE;
		return;
	}
	result = gpgme_op_sign_result(intern->ctx);
	if (result->invalid_signers) {
		GNUPG_ERR("invalid signers found");
		gpgme_data_release(in);
		gpgme_data_release(out);
		return;
	}
	if (!result->signatures) {
		GNUPG_ERR("no signature in result");
		gpgme_data_release(in);
		gpgme_data_release(out);
		return;
	}
	userret = gpgme_data_release_and_get_mem(out, &ret_size);
	if (ret_size < 1) {
		RETVAL_FALSE;
	} else {
		RETVAL_STRINGL(userret, ret_size);
	}
	gpgme_data_release(in);
	gpgme_free(userret);
}
/* }}} */

/* {{{ proto string gnupg_encrypt(string text)
 * encrypts the given text with the key, which was set with setencryptkey before
 * and returns the encrypted text
 */
PHP_FUNCTION(gnupg_encrypt)
{
	zval *object = NULL;
	char *value = NULL;
	size_t value_len;
	char *userret = NULL;
	size_t ret_size;
	gpgme_data_t in, out;
	gpgme_encrypt_result_t result;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
				&value, &value_len) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Os",
				&object, gnupg_class_entry, &value, &value_len) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	if (!intern->encryptkeys) {
		GNUPG_ERR("no key for encryption set");
		return;
	}
	if (!PHP_GNUPG_DO(gpgme_data_new_from_mem(&in, value, value_len, 0))) {
		GNUPG_ERR("could no create in-data buffer");
		return;
	}
	if (!PHP_GNUPG_DO(intern->err = gpgme_data_new(&out))) {
		GNUPG_ERR("could not create out-data buffer");
		gpgme_data_release(in);
		return;
	}
	if (!PHP_GNUPG_DO(gpgme_op_encrypt(intern->ctx, intern->encryptkeys,
			GPGME_ENCRYPT_ALWAYS_TRUST, in, out))) {
		GNUPG_ERR("encrypt failed");
		gpgme_data_release(in);
		gpgme_data_release(out);
		return;
	}
	result = gpgme_op_encrypt_result(intern->ctx);
	if (result->invalid_recipients) {
		GNUPG_ERR("Invalid recipient encountered");
		gpgme_data_release(in);
		gpgme_data_release(out);
		return;
	}
	userret	= gpgme_data_release_and_get_mem(out, &ret_size);
	gpgme_data_release(in);
	if (userret == NULL || ret_size < 1) {
		RETVAL_FALSE;
	} else {
		RETVAL_STRINGL(userret, ret_size);
	}
	gpgme_free(userret);
}
/* }}} */

/* {{{ proto string gnupg_encrypt_sign(string text)
 * encrypts and signs the given text with the keys, which weres set
 * with setencryptkey and setsignkey before, and returns the encrypted text
 */
PHP_FUNCTION(gnupg_encryptsign)
{
	zval *object = NULL;
	char *value = NULL;
	size_t value_len;
	char *userret = NULL;
	size_t ret_size;
	gpgme_data_t in, out;
	gpgme_encrypt_result_t result;
	gpgme_sign_result_t sign_result;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
				&value, &value_len) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Os",
				&object, gnupg_class_entry, &value, &value_len) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	if (!intern->encryptkeys) {
		GNUPG_ERR("no key for encryption set");
		return;
	}
	gpgme_set_passphrase_cb(intern->ctx, passphrase_cb, intern);
	if (!PHP_GNUPG_DO(gpgme_data_new_from_mem (&in, value, value_len, 0))) {
		GNUPG_ERR("could not create in-data buffer");
		return;
	}
	if (!PHP_GNUPG_DO(gpgme_data_new(&out))) {
		GNUPG_ERR("could not create out-data buffer");
		gpgme_data_release(in);
		return;
	}
	if (!PHP_GNUPG_DO(gpgme_op_encrypt_sign(intern->ctx, intern->encryptkeys,
			GPGME_ENCRYPT_ALWAYS_TRUST, in, out))) {
		if (!intern->errortxt) {
			GNUPG_ERR("encrypt-sign failed");
		}
		gpgme_data_release(in);
		gpgme_data_release(out);
		RETVAL_FALSE;
		return;
	}

	result = gpgme_op_encrypt_result (intern->ctx);
	if (result->invalid_recipients) {
		GNUPG_ERR("Invalid recipient encountered");
		gpgme_data_release(in);
		gpgme_data_release(out);
		return;
	}

	sign_result = gpgme_op_sign_result (intern->ctx);
	if (sign_result->invalid_signers) {
		GNUPG_ERR("invalid signers found");
		gpgme_data_release(in);
		gpgme_data_release(out);
		return;
	}
	if (!sign_result->signatures) {
		GNUPG_ERR("could not find a signature");
		gpgme_data_release(in);
		gpgme_data_release(out);
		return;
	}

	userret = gpgme_data_release_and_get_mem(out, &ret_size);
	gpgme_data_release(in);
	if (userret == NULL || ret_size < 1) {
		RETVAL_FALSE;
	} else {
		RETVAL_STRINGL(userret, ret_size);
	}
	gpgme_free(userret);
}
/* }}} */

/* {{{ proto array gnupg_verify(string text, string signature [, string &plaintext])
 * verifies the given clearsigned text and returns information about the result in an array
 */
PHP_FUNCTION(gnupg_verify)
{
	zval *object = NULL;
	gpgme_data_t gpgme_text, gpgme_sig;
	gpgme_verify_result_t gpgme_result;
	/* text without the signature, if its a detached one, or the text incl the sig */
	char *signed_text = NULL;
	size_t signed_text_len;
	/* signature, if its a detached one */
	zval *signature = NULL;
	/* signed_text without the signature if its not a detached sig */
	zval *plain_text = NULL;
	char *gpg_plain;
	size_t gpg_plain_len;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "sz|z",
				&signed_text, &signed_text_len, &signature, &plain_text) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Osz|z",
				&object, gnupg_class_entry, &signed_text, &signed_text_len, &signature, &plain_text) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	if (Z_TYPE_P(signature) == IS_STRING) { /* detached signature */
		/* setup signature-databuffer for gpgme */
		if (!PHP_GNUPG_DO(gpgme_data_new_from_mem(
				&gpgme_sig, Z_STRVAL_P(signature), Z_STRLEN_P(signature), 0))) {
			GNUPG_ERR("could not create signature-databuffer");
			return;
		}
		/* and the text */
		if (!PHP_GNUPG_DO(gpgme_data_new_from_mem(
				&gpgme_text, signed_text, signed_text_len, 0))) {
			GNUPG_ERR("could not create text-databuffer");
			gpgme_data_release(gpgme_sig);
			return;
		}
		/* now verify sig + text */
		if (!PHP_GNUPG_DO(gpgme_op_verify(intern->ctx, gpgme_sig, gpgme_text, NULL))) {
			GNUPG_ERR("verify failed");
			gpgme_data_release(gpgme_sig);
			gpgme_data_release(gpgme_text);
			return;
		}
	} else { /* clearsign or normal signature */
		if (!PHP_GNUPG_DO(gpgme_data_new_from_mem(
				&gpgme_sig, signed_text, signed_text_len, 0))) {
			GNUPG_ERR("could not create signature-databuffer");
			return;
		}
		/* set a NULL databuffer for gpgme */
		if (!PHP_GNUPG_DO(gpgme_data_new_from_mem(&gpgme_text, NULL, 0, 0))) {
			GNUPG_ERR("could not create text-databuffer");
			gpgme_data_release(gpgme_sig);
			return;
		}
		/* and verify the 'signature' */
		if (!PHP_GNUPG_DO(gpgme_op_verify(intern->ctx, gpgme_sig, NULL, gpgme_text))) {
			GNUPG_ERR("verify failed");
			gpgme_data_release(gpgme_sig);
			gpgme_data_release(gpgme_text);
			return;
		}
	}
	/* now get the result */
	gpgme_result = gpgme_op_verify_result(intern->ctx);
	if (!gpgme_result->signatures) {
		GNUPG_ERR("no signature found");
		gpgme_data_release(gpgme_text);
	} else {
		/* fetch all signatures in an array */
		gnupg_fetchsignatures(gpgme_result->signatures, return_value);
		/* get a 'plain' version of the text without a signature */
		gpg_plain = gpgme_data_release_and_get_mem(gpgme_text, &gpg_plain_len);
		if (gpg_plain && gpg_plain_len > 0 && plain_text) {
			php_gnupg_assign_ref_stringl(plain_text, gpg_plain, gpg_plain_len);
		}
		gpgme_free(gpg_plain);
	}
	gpgme_data_release(gpgme_sig);
}
/* }}} */

/* {{{ proto string gnupg_decrypt(string enctext)
 * decrypts the given enctext
 */
PHP_FUNCTION(gnupg_decrypt)
{
	zval *object = NULL;
	char *enctxt;
	size_t enctxt_len;
	char *userret;
	size_t ret_size;
	gpgme_data_t in, out;
	gpgme_decrypt_result_t result;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
				&enctxt, &enctxt_len) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Os",
				&object, gnupg_class_entry, &enctxt, &enctxt_len) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	gpgme_set_passphrase_cb(intern->ctx, passphrase_decrypt_cb, intern);

	if (!PHP_GNUPG_DO(gpgme_data_new_from_mem(&in, enctxt, enctxt_len, 0))) {
		GNUPG_ERR("could not create in-data buffer");
		return;
	}
	if ((intern->err = gpgme_data_new(&out)) != GPG_ERR_NO_ERROR) {
		GNUPG_ERR("could not create out-data buffer");
		gpgme_data_release(in);
		return;
	}
	if (!PHP_GNUPG_DO(gpgme_op_decrypt(intern->ctx, in, out))) {
		if (!intern->errortxt) {
			GNUPG_ERR("decrypt failed");
		}
		gpgme_data_release(in);
		gpgme_data_release(out);
		RETVAL_FALSE;
		return;
	}
	result = gpgme_op_decrypt_result(intern->ctx);
	if (result->unsupported_algorithm) {
		GNUPG_ERR("unsupported algorithm");
		gpgme_data_release(in);
		gpgme_data_release(out);
		return;
	}
	userret = gpgme_data_release_and_get_mem(out, &ret_size);

	gpgme_data_release(in);
	if (userret != NULL) {
		RETVAL_STRINGL(userret, ret_size);
		gpgme_free(userret);
	} else {
		RETVAL_EMPTY_STRING();
	}
}
/* }}} */

/* {{{ proto string gnupg_decryptverify(string enctext, string &plaintext)
 * decrypts the given enctext
 */
PHP_FUNCTION(gnupg_decryptverify)
{
	zval *object = NULL;
	char *enctxt;
	size_t enctxt_len;
	zval *plaintext;
	char *userret;
	size_t ret_size;
	gpgme_data_t in, out;
	gpgme_decrypt_result_t decrypt_result;
	gpgme_verify_result_t verify_result;
	int unsupported_algorithm, has_signatures = 0;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "sz",
				&enctxt, &enctxt_len, &plaintext) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Osz",
				&object, gnupg_class_entry, &enctxt, &enctxt_len, &plaintext) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	gpgme_set_passphrase_cb(intern->ctx, passphrase_decrypt_cb, intern);

	if (!PHP_GNUPG_DO(gpgme_data_new_from_mem(&in, enctxt, enctxt_len, 0))) {
		GNUPG_ERR("could not create in-data buffer");
		return;
	}
	if (!PHP_GNUPG_DO(gpgme_data_new(&out))) {
		GNUPG_ERR("could not create out-data buffer");
		gpgme_data_release(in);
		return;
	}
	if (!PHP_GNUPG_DO(gpgme_op_decrypt_verify(intern->ctx, in, out))) {
		if (!intern->errortxt) {
			GNUPG_ERR("decrypt-verify failed");
		}
		gpgme_data_release(in);
		gpgme_data_release(out);
		RETVAL_FALSE;
		return;
	}
	userret = gpgme_data_release_and_get_mem(out, &ret_size);
	gpgme_data_release(in);
	decrypt_result = gpgme_op_decrypt_result(intern->ctx);
	unsupported_algorithm = decrypt_result->unsupported_algorithm != NULL;
	if (!unsupported_algorithm) {
		verify_result = gpgme_op_verify_result(intern->ctx);
		if (verify_result->signatures) {
			gnupg_fetchsignatures(verify_result->signatures, return_value);
			has_signatures = 1;
		}
	}
	/* the context results cannot be used after the assignment as it can run user code */
	php_gnupg_assign_ref_stringl(plaintext, userret, ret_size);
	gpgme_free(userret);
	if (unsupported_algorithm) {
		GNUPG_ERR("unsupported algorithm");
	} else if (!has_signatures) {
		GNUPG_ERR("no signature found");
	}
}
/* }}} */

/* {{{ proto string gnupg_export(string pattern)
 * exports the first public key which matches against the given pattern
 */
PHP_FUNCTION(gnupg_export)
{
	zval *object = NULL;
	char *searchkey = NULL;
	size_t searchkey_len;
	char *userret;
	size_t ret_size;
	gpgme_data_t  out;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
				&searchkey, &searchkey_len) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Os",
				&object, gnupg_class_entry, &searchkey, &searchkey_len) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	if (!PHP_GNUPG_DO(gpgme_data_new(&out))) {
		GNUPG_ERR("could not create data buffer");
		return;
	}
	if (!PHP_GNUPG_DO(gpgme_op_export(intern->ctx, searchkey, 0, out))) {
		GNUPG_ERR("export failed");
		gpgme_data_release(out);
		return;
	}
	userret = gpgme_data_release_and_get_mem(out, &ret_size);
	if (ret_size < 1) {
		RETVAL_FALSE;
	} else {
		RETVAL_STRINGL(userret, ret_size);
	}
	gpgme_free(userret);
}
/* }}} */

/* {{{ proto array gnupg_import(string key)
 * imports the given key and returns a status-array
 */
PHP_FUNCTION(gnupg_import)
{
	zval *object = NULL;
	char *importkey = NULL;
	size_t importkey_len;
	gpgme_data_t in;
	gpgme_import_result_t result;
	gpgme_import_status_t import_status, imported_status = NULL;
	zval imports, import;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
				&importkey, &importkey_len) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Os",
				&object, gnupg_class_entry, &importkey, &importkey_len) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	if (!PHP_GNUPG_DO(gpgme_data_new_from_mem(&in, importkey, importkey_len, 0))) {
		GNUPG_ERR("could not create in-data buffer");
		return;
	}
	if (!PHP_GNUPG_DO(gpgme_op_import(intern->ctx, in))) {
		GNUPG_ERR("import failed");
		gpgme_data_release(in);
		return;
	}
	gpgme_data_release(in);
	result = gpgme_op_import_result(intern->ctx);

	/* find the first successfully imported key */
	if (result) {
		for (import_status = result->imports; import_status; import_status = import_status->next) {
			if (import_status->result == GPG_ERR_NO_ERROR) {
				imported_status = import_status;
				break;
			}
		}
	}
	if (!imported_status) {
		GNUPG_ERR("no key imported");
		return;
	}
	array_init(return_value);
	add_assoc_long(return_value, "imported", result->imported);
	add_assoc_long(return_value, "unchanged", result->unchanged);
	add_assoc_long(return_value, "newuserids", result->new_user_ids);
	add_assoc_long(return_value, "newsubkeys", result->new_sub_keys);
	add_assoc_long(return_value, "secretimported", result->secret_imported);
	add_assoc_long(return_value, "secretunchanged", result->secret_unchanged);
	add_assoc_long(return_value, "newsignatures", result->new_signatures);
	add_assoc_long(return_value, "skippedkeys", result->skipped_new_keys);
	add_assoc_long(return_value, "considered", result->considered);
	add_assoc_long(return_value, "nouserid", result->no_user_id);
	add_assoc_long(return_value, "newrevocations", result->new_revocations);
	add_assoc_long(return_value, "secretread", result->secret_read);
	add_assoc_long(return_value, "notimported", result->not_imported);
	add_assoc_string(return_value, "fingerprint", imported_status->fpr);
	array_init(&imports);
	for (import_status = result->imports; import_status; import_status = import_status->next) {
		array_init(&import);
		add_assoc_string(&import, "fingerprint", import_status->fpr);
		add_assoc_long(&import, "result", import_status->result);
		add_assoc_long(&import, "status", import_status->status);
		add_next_index_zval(&imports, &import);
	}
	add_assoc_zval(return_value, "imports", &imports);
}
/* }}} */

/* {{{ proto book gnupg_deletekey(string key)
 *	deletes a key from the keyring
 */
PHP_FUNCTION(gnupg_deletekey)
{
	zval *object = NULL;
	char *key;
	size_t key_len;
	zend_bool allow_secret = 0;
	gpgme_key_t	gpgme_key;
	unsigned int flags = 0;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "s|b",
				&key, &key_len, &allow_secret) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Os|b",
				&object, gnupg_class_entry, &key, &key_len, &allow_secret) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	if (!PHP_GNUPG_DO(gpgme_get_key(intern->ctx, key, &gpgme_key, 0))) {
		GNUPG_ERR("get_key failed");
		return;
	}
	if (allow_secret) {
		flags = GPGME_DELETE_ALLOW_SECRET;
	}
	if (!PHP_GNUPG_DO(gpgme_op_delete(intern->ctx, gpgme_key, flags))) {
		GNUPG_ERR("delete failed");
		RETVAL_FALSE;
	} else {
		RETVAL_TRUE;
	}
	gpgme_key_unref(gpgme_key);
}
/* }}} */

#if GPGME_VERSION_NUMBER < 0x020000  /* GPGME < 2.0.0 */

/* {{{ proto array gnupg_gettrustlist(string pattern)
* searching for trust items which match PATTERN
*/
PHP_FUNCTION(gnupg_gettrustlist)
{
	zval *object = NULL;
	char *pattern;
	size_t pattern_len;
	zval sub_arr;
	gpgme_trust_item_t item;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
				&pattern, &pattern_len) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Os",
				&object, gnupg_class_entry, &pattern, &pattern_len) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	if (!PHP_GNUPG_DO(gpgme_op_trustlist_start(intern->ctx, pattern, 0))) {
		GNUPG_ERR("could not start trustlist");
		return;
	}
	array_init(return_value);
	while (PHP_GNUPG_DO(gpgme_op_trustlist_next(intern->ctx, &item))) {
		array_init(&sub_arr);

		add_assoc_long(&sub_arr, "level", item->level);
		add_assoc_long(&sub_arr, "type", item->type);
		add_assoc_string(&sub_arr, "keyid", item->keyid);
		add_assoc_string(&sub_arr, "ownertrust", item->owner_trust);
		add_assoc_string(&sub_arr, "validity", item->validity);
		/* the name is set only for the user ID items */
		add_assoc_string(&sub_arr, "name", item->name ? item->name : "");
		gpgme_trust_item_unref(item);
		add_next_index_zval(return_value, &sub_arr);
	}
	if (gpgme_err_code(intern->err) != GPG_ERR_EOF) {
		zval_ptr_dtor(return_value);
		RETVAL_FALSE;
		GNUPG_ERR("could not list trust items");
		return;
	}
	intern->err = GPG_ERR_NO_ERROR;
}
/* }}} */

#endif /* GPGME < 2.0.0 */

/* {{{ php_gnupg_key_sig_is_preferred
 * prefers good signature, then the newest one and then revocation
 */
static int php_gnupg_key_sig_is_preferred(gpgme_key_sig_t sig, gpgme_key_sig_t selected)
{
	int sig_good = gpgme_err_code(sig->status) == GPG_ERR_NO_ERROR;
	int selected_good = gpgme_err_code(selected->status) == GPG_ERR_NO_ERROR;

	if (sig_good != selected_good) {
		return sig_good;
	}
	if (sig->timestamp != selected->timestamp) {
		return sig->timestamp > selected->timestamp;
	}

	return sig->revoked && !selected->revoked;
}
/* }}} */

/* {{{ php_gnupg_key_sig_to_array */
static void php_gnupg_key_sig_to_array(gpgme_key_sig_t sig, zval *sig_arr)
{
	array_init(sig_arr);
	add_assoc_string(sig_arr, "uid", sig->uid);
	add_assoc_string(sig_arr, "name", sig->name);
	add_assoc_string(sig_arr, "email", sig->email);
	add_assoc_string(sig_arr, "comment", sig->comment);
	add_assoc_long(sig_arr, "expires", sig->expires);
	add_assoc_bool(sig_arr, "revoked", sig->revoked);
	add_assoc_bool(sig_arr, "expired", sig->expired);
	add_assoc_bool(sig_arr, "invalid", sig->invalid);
	add_assoc_long(sig_arr, "timestamp", sig->timestamp);
	add_assoc_string(sig_arr, "keyid", sig->keyid);
	add_assoc_long(sig_arr, "sig_class", sig->sig_class);
	add_assoc_long(sig_arr, "status", sig->status);
}
/* }}} */

/* {{{ proto array gnupg_listsignatures(string keyid) */
PHP_FUNCTION(gnupg_listsignatures)
{
	zval *object = NULL;
	char	*keyid;
	size_t keyid_len;

	zval sub_arr;
	zval sig_arr;
	zval signer_sigs;
	zval *signer;
	HashTable selected_sigs;
	size_t sig_keyid_len;

	gpgme_key_t		gpgme_key;
	gpgme_user_id_t	gpgme_userid;
	gpgme_key_sig_t	gpgme_signature;
	gpgme_key_sig_t	selected_sig;
	gpgme_keylist_mode_t keylist_mode;
	gpgme_error_t get_key_err;

	GNUPG_GETOBJ();

	if (this) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
				&keyid, &keyid_len) == FAILURE) {
			return;
		}
	} else {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "Os",
				&object, gnupg_class_entry, &keyid, &keyid_len) == FAILURE) {
			return;
		}
		intern = Z_GNUPG_P(object);
	}

	intern->errortxt = NULL;

	keylist_mode = gpgme_get_keylist_mode(intern->ctx);
	if (!PHP_GNUPG_DO(gpgme_set_keylist_mode(intern->ctx, keylist_mode | GPGME_KEYLIST_MODE_SIGS))) {
		GNUPG_ERR("could not switch to sigmode");
		return;
	}
	get_key_err = gpgme_get_key(intern->ctx, keyid, &gpgme_key, 0);
	/* restore the original mode so other key listing operations are not affected */
	gpgme_set_keylist_mode(intern->ctx, keylist_mode);
	if (!PHP_GNUPG_DO(get_key_err)) {
		GNUPG_ERR("get_key failed. given key not unique?");
		return;
	}
	if (!gpgme_key->uids) {
		GNUPG_ERR("no uids found");
		gpgme_key_unref(gpgme_key);
		return;
	}
	array_init(return_value);
	gpgme_userid = gpgme_key->uids;
	while (gpgme_userid) {
		array_init(&sub_arr);
		/* select the signature that represents each signer */
		zend_hash_init(&selected_sigs, 8, NULL, NULL, 0);
		gpgme_signature = gpgme_userid->signatures;
		while (gpgme_signature) {
			sig_keyid_len = strlen(gpgme_signature->keyid);
			selected_sig = zend_hash_str_find_ptr(&selected_sigs, gpgme_signature->keyid, sig_keyid_len);
			if (!selected_sig || php_gnupg_key_sig_is_preferred(gpgme_signature, selected_sig)) {
				zend_hash_str_update_ptr(
						&selected_sigs, gpgme_signature->keyid, sig_keyid_len, gpgme_signature);
			}
			gpgme_signature = gpgme_signature->next;
		}
		/* add the selected signature with all signatures of each signer */
		gpgme_signature = gpgme_userid->signatures;
		while (gpgme_signature) {
			sig_keyid_len = strlen(gpgme_signature->keyid);
			signer = zend_symtable_str_find(Z_ARRVAL(sub_arr), gpgme_signature->keyid, sig_keyid_len);
			if (!signer) {
				selected_sig = zend_hash_str_find_ptr(&selected_sigs, gpgme_signature->keyid, sig_keyid_len);
				php_gnupg_key_sig_to_array(selected_sig, &sig_arr);
				array_init(&signer_sigs);
				add_assoc_zval(&sig_arr, "signatures", &signer_sigs);
				signer = zend_symtable_str_update(
						Z_ARRVAL(sub_arr), gpgme_signature->keyid, sig_keyid_len, &sig_arr);
			}
			php_gnupg_key_sig_to_array(gpgme_signature, &sig_arr);
			add_next_index_zval(
					zend_hash_str_find(Z_ARRVAL_P(signer), "signatures", sizeof("signatures") - 1), &sig_arr);
			gpgme_signature = gpgme_signature->next;
		}
		zend_hash_destroy(&selected_sigs);
		add_assoc_zval(return_value, gpgme_userid->uid, &sub_arr);
		gpgme_userid = gpgme_userid->next;
	}
	gpgme_key_unref(gpgme_key);
}
/* }}} */

/*
 * Local variables:
 * tab-width: 4
 * c-basic-offset: 4
 * End:
 * vim600: noet sw=4 ts=4 fdm=marker
 * vim<600: noet sw=4 ts=4
 */
