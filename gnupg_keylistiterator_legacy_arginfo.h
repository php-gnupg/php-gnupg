/* This is a generated file, edit gnupg_keylistiterator.stub.php instead.
 * Stub hash: 908f8dfa058f5f7acf7496eefbc471231166f422 */

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_keylistiterator___construct, 0, 0, 0)
	ZEND_ARG_INFO(0, pattern)
	ZEND_ARG_INFO(0, options)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_gnupg_keylistiterator_current, 0, 0, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_gnupg_keylistiterator_key arginfo_class_gnupg_keylistiterator_current

#define arginfo_class_gnupg_keylistiterator_next arginfo_class_gnupg_keylistiterator_current

#define arginfo_class_gnupg_keylistiterator_rewind arginfo_class_gnupg_keylistiterator_current

#define arginfo_class_gnupg_keylistiterator_valid arginfo_class_gnupg_keylistiterator_current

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
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif
	zend_class_implements(class_entry, 1, class_entry_Iterator);

	return class_entry;
}
