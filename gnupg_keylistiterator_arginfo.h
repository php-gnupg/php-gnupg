/* This is a generated file, edit gnupg_keylistiterator.stub.php instead.
 * Stub hash: 908f8dfa058f5f7acf7496eefbc471231166f422 */

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_keylistiterator___construct, 0, 0, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, pattern, IS_STRING, 1, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, options, IS_ARRAY, 0, "[]")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_gnupg_keylistiterator_current, 0, 0, IS_MIXED, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_gnupg_keylistiterator_key arginfo_class_gnupg_keylistiterator_current

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_gnupg_keylistiterator_next, 0, 0, IS_VOID, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_gnupg_keylistiterator_rewind arginfo_class_gnupg_keylistiterator_next

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_gnupg_keylistiterator_valid, 0, 0, _IS_BOOL, 0)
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

static zend_class_entry *register_class_gnupg_keylistiterator(zend_class_entry *class_entry_Iterator)
{
	zend_class_entry ce, *class_entry;

	INIT_CLASS_ENTRY(ce, "gnupg_keylistiterator", class_gnupg_keylistiterator_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL|ZEND_ACC_NO_DYNAMIC_PROPERTIES|ZEND_ACC_NOT_SERIALIZABLE);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
#if (PHP_VERSION_ID >= 80100)
	class_entry->ce_flags |= ZEND_ACC_FINAL|ZEND_ACC_NO_DYNAMIC_PROPERTIES|ZEND_ACC_NOT_SERIALIZABLE;
#elif (PHP_VERSION_ID >= 80000)
	class_entry->ce_flags |= ZEND_ACC_FINAL|ZEND_ACC_NO_DYNAMIC_PROPERTIES;
#endif
#endif
	zend_class_implements(class_entry, 1, class_entry_Iterator);

	return class_entry;
}
