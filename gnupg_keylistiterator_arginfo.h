/* This is a generated file, edit gnupg_keylistiterator.stub.php instead.
 * Stub hash: f38f8ca3f7e5e34f495bd2245dcade61756a2f69 */

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_keylistiterator___construct, 0, 0, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, pattern, IS_STRING, 1, "null")
ZEND_END_ARG_INFO()

#if (PHP_VERSION_ID >= 80100)
ZEND_BEGIN_ARG_WITH_TENTATIVE_RETURN_TYPE_INFO_EX(arginfo_class_gnupg_keylistiterator_current, 0, 0, IS_MIXED, 0)
#else
ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_keylistiterator_current, 0, 0, 0)
#endif
ZEND_END_ARG_INFO()

#define arginfo_class_gnupg_keylistiterator_key arginfo_class_gnupg_keylistiterator_current

#if (PHP_VERSION_ID >= 80100)
ZEND_BEGIN_ARG_WITH_TENTATIVE_RETURN_TYPE_INFO_EX(arginfo_class_gnupg_keylistiterator_next, 0, 0, IS_VOID, 0)
#else
ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_keylistiterator_next, 0, 0, 0)
#endif
ZEND_END_ARG_INFO()

#define arginfo_class_gnupg_keylistiterator_rewind arginfo_class_gnupg_keylistiterator_next

#if (PHP_VERSION_ID >= 80100)
ZEND_BEGIN_ARG_WITH_TENTATIVE_RETURN_TYPE_INFO_EX(arginfo_class_gnupg_keylistiterator_valid, 0, 0, _IS_BOOL, 0)
#else
ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_keylistiterator_valid, 0, 0, 0)
#endif
ZEND_END_ARG_INFO()

ZEND_METHOD(gnupg_keylistiterator, __construct);
ZEND_METHOD(gnupg_keylistiterator, current);
ZEND_METHOD(gnupg_keylistiterator, key);
ZEND_METHOD(gnupg_keylistiterator, next);
ZEND_METHOD(gnupg_keylistiterator, rewind);
ZEND_METHOD(gnupg_keylistiterator, valid);

static const zend_function_entry class_gnupg_keylistiterator_methods[] = {
	ZEND_ME(gnupg_keylistiterator, __construct, arginfo_class_gnupg_keylistiterator___construct, ZEND_ACC_PUBLIC)
	ZEND_ME(gnupg_keylistiterator, current, arginfo_class_gnupg_keylistiterator_current, ZEND_ACC_PUBLIC)
	ZEND_ME(gnupg_keylistiterator, key, arginfo_class_gnupg_keylistiterator_key, ZEND_ACC_PUBLIC)
	ZEND_ME(gnupg_keylistiterator, next, arginfo_class_gnupg_keylistiterator_next, ZEND_ACC_PUBLIC)
	ZEND_ME(gnupg_keylistiterator, rewind, arginfo_class_gnupg_keylistiterator_rewind, ZEND_ACC_PUBLIC)
	ZEND_ME(gnupg_keylistiterator, valid, arginfo_class_gnupg_keylistiterator_valid, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};
