<?php

require_once __DIR__ . "/vars.inc";

class gnupgt {
	/**
     * Get the GnuPG binary path.
     *
     * @return string
     */
    static public function get_gpg_binary()
    {
        return getenv("GNUPGFILENAME") ?: "gpg";
    }

    /**
     * Get the GnuPG version.
     *
     * @return string|null
     */
    static public function get_gpg_version()
    {
        $gpgBinary = escapeshellcmd(self::get_gpg_binary());
        exec("$gpgBinary --version 2>&1", $output, $return_var);
        if ($return_var !== 0 || empty($output)) {
            return null;
        }

        // Extract the version number (typically in the first line like "gpg (GnuPG) 2.3.3")
        if (preg_match('/\b(\d+\.\d+\.\d+)\b/', $output[0], $matches)) {
            return $matches[1];
        }

        return null;
    }

    /**
     * Compare the GnuPG version.
     *
     * @param string $version The version to compare against.
     * @param string $operator One of "lt", "le", "eq", "ne", "ge", "gt".
     * @return bool|null Returns comparison result or null if version cannot be determined.
     */
    static public function gpg_version_compare($version, $operator)
    {
        $current_version = self::get_gpg_version();
        if ($current_version === null) {
            return null; // Unable to determine GnuPG version
        }

        return version_compare($current_version, $version, $operator);
    }

    /**
     * Create a new gnupg instance.
     *
     * @return gnupg
     */
    static public function create_instance()
    {
        $file_name = self::get_gpg_binary();
        if ($file_name === "gpg") {
            return new gnupg();
        }
        return new gnupg(['file_name' => $file_name]);
    }

    /**
     * Import a single key
     */
    static public function import_key($privkey = null)
    {
        global $testkey;

        self::reset_key();

        $gpg = self::create_instance();
        $gpg->import(is_null($privkey) ? $testkey : $privkey);
    }

    /**
     * Check whether the GnuPG binary supports Kyber (post-quantum encryption).
     *
     * @return bool
     */
    static public function gpg_supports_kyber()
    {
        $gpgBinary = escapeshellcmd(self::get_gpg_binary());
        exec("$gpgBinary --version 2>&1", $output, $return_var);
        if ($return_var !== 0) {
            return false;
        }
        foreach ($output as $line) {
            if (strpos($line, 'Pubkey:') === 0) {
                return stripos($line, 'Kyber') !== false;
            }
        }
        return false;
    }

    /**
     * Run GnuPG binary in batch mode with the supplied arguments.
     *
     * @param array $args
     * @param string|null $passphrase
     * @param array $output
     * @return bool
     */
    static private function run_gpg($args, $passphrase = null, &$output = null)
    {
        $cmd = escapeshellcmd(self::get_gpg_binary()) . ' --batch --quiet';
        if (!is_null($passphrase)) {
            $cmd .= ' --pinentry-mode loopback --passphrase ' . escapeshellarg($passphrase);
        }
        foreach ($args as $arg) {
            $cmd .= ' ' . escapeshellarg($arg);
        }
        exec($cmd . ' 2>&1', $output, $return_var);
        if ($return_var !== 0) {
            echo implode("\n", $output), "\n";
            return false;
        }
        return true;
    }

    /**
     * Generate a new key with post-quantum encryption subkey.
     *
     * @param string $uid
     * @param string $passphrase
     * @param string|null $subkey_algo Encryption subkey algorithm or null to use the default one.
     * @return bool
     */
    static public function generate_pqc_key($uid, $passphrase, $subkey_algo = null)
    {
        self::reset_key();

        if (is_null($subkey_algo)) {
            return self::run_gpg(array('--quick-gen-key', $uid, 'pqc', 'default', 'never'), $passphrase);
        }

        if (!self::run_gpg(array('--quick-gen-key', $uid, 'bp384', 'cert,sign', 'never'), $passphrase)) {
            return false;
        }
        if (!self::run_gpg(array('--with-colons', '--list-keys', $uid), null, $output)) {
            return false;
        }
        foreach ($output as $line) {
            $fields = explode(':', $line);
            if ($fields[0] === 'fpr') {
                return self::run_gpg(
                    array('--quick-add-key', $fields[9], $subkey_algo, 'encr', 'never'),
                    $passphrase
                );
            }
        }
        return self::error("primary key fingerprint not found");
    }

    /**
     * Import all keys
     */
    static public function import_keys()
    {
        global $testkey, $testkey2, $testkey3;

        self::reset_key();

        $gpg = self::create_instance();
        $gpg->import($testkey);
        $gpg->import($testkey2);
        $gpg->import($testkey3);
    }

    /**
     * Delete all keys.
     * @param null|string $homeDir
     */
    static public function delete_key($homeDir = null)
    {
        if (is_null($homeDir)) {
            $homeDir = self::get_home_dir();
        }
        if (!is_dir($homeDir)) {
            return;
        }
        self::delete_dir_content($homeDir);
        rmdir($homeDir);
    }

    /**
     * Delete all files and directories in the supplied directory.
     *
     * @param string $dir
     */
    static private function delete_dir_content($dir)
    {
        foreach (scandir($dir) as $filename) {
            if ($filename === '.' || $filename === '..') {
                continue;
            }
            $path = "$dir/$filename";
            if (is_dir($path) && !is_link($path)) {
                self::delete_dir_content($path);
                rmdir($path);
            } else {
                unlink($path);
            }
        }
    }

    /**
     * Initialize key directory.
     */
    static public function init_key_dir()
    {
        mkdir(self::get_home_dir());
        mkdir(self::get_priv_key_dir(), 0700);
        // disable passphrase caching in gpg-agent
        file_put_contents(self::get_home_dir() . '/gpg-agent.conf', "default-cache-ttl 0\n");
    }

    /**
     * Reset all keys.
     */
    static public function reset_key()
    {
        self::delete_key();
        self::init_key_dir();
    }

    /**
     * Get home directory.
     *
     * @return string
     */
    static private function get_home_dir()
    {
        return __DIR__ . '/home';
    }

    /**
     * Get private key directory (for GPG2).
     * @param null|string $homeDir
     * @return string
     */
    static private function get_priv_key_dir($homeDir = null)
    {
        if (is_null($homeDir)) {
            $homeDir = self::get_home_dir();
        }
        return $homeDir . '/private-keys-v1.d';
    }

    /**
     * Print error message and return false.
     *
     * @param string $msg
     * @return bool
     */
    static private function error($msg)
    {
        echo "ERROR: " . $msg;
        return false;
    }

    /**
     * Check single array value.
     *
     * @param mixed $expected
     * @param array $a
     * @param string $key1
     * @return bool
     */
    static public function check_array($expected, $a, $key1)
    {
        $args = func_get_args();
        $keys = array_splice($args, 2);
        $value = $a;
        foreach ($keys as $key) {
            if (!isset($value[$key])) {
                return self::error("key $key not found in the array");
            }
            $value = $value[$key];
        }
        if ($value !== $expected) {

            return self::error(
                sprintf(
                    "key %s value %s does not match expected %s\n",
                    $key,
                    var_export($value, true),
                    var_export($expected, true)
                )
            );
        }

        return true;
    }

    /**
     * Check single array value but only for GpgME version higher than supplied.
     *
     * @param mixed $expected
     * @param array $a
     * @param string $key1
     * @return bool
     */
    static public function check_array_from_version($version, $expected, $a, $key1)
    {
        if (version_compare(GNUPG_GPGME_VERSION,  $version) < 0) {
            return true;
        }

        $args = func_get_args();
        return call_user_func_array('gnupgt::check_array', array_splice($args, 1));
    }

    /**
     * Check keyinfo for var key
     *
     * @param $ret
     * @param $secret_only
     */
    static public function check_keyinfo($ret, $secret_only) {
        self::check_array(false, $ret, 0, 'disabled');
        self::check_array(false, $ret, 0, 'expired');
        self::check_array(false, $ret, 0, 'revoked');
        self::check_array($secret_only, $ret, 0, 'is_secret');
        self::check_array(true, $ret, 0, 'can_sign');
        self::check_array(true, $ret, 0, 'can_encrypt');
        // uid
        self::check_array('PHP GnuPG', $ret, 0, 'uids', 0, 'name');
        self::check_array('', $ret, 0, 'uids', 0, 'comment');
        self::check_array('gnupg@php.net', $ret, 0, 'uids', 0, 'email');
        self::check_array('PHP GnuPG <gnupg@php.net>', $ret, 0, 'uids', 0, 'uid');
        self::check_array(false, $ret, 0, 'uids', 0, 'revoked');
        self::check_array(false, $ret, 0, 'uids', 0, 'invalid');
        self::check_array(false, $ret, 0, 'uids', 0, 'invalid');
        // subkey 1
        self::check_array("2DF0DD02DC9B70B7F64F572E669E775E0A6284B3", $ret, 0, 'subkeys', 0, 'fingerprint');
        self::check_array("669E775E0A6284B3", $ret, 0, 'subkeys', 0, 'keyid');
        self::check_array(1567958444, $ret, 0, 'subkeys', 0, 'timestamp');
        self::check_array(0, $ret, 0, 'subkeys', 0, 'expires');
        self::check_array($secret_only, $ret, 0, 'subkeys', 0, 'is_secret');
        self::check_array(false, $ret, 0, 'subkeys', 0, 'can_encrypt');
        self::check_array(true, $ret, 0, 'subkeys', 0, 'can_sign');
        self::check_array(false, $ret, 0, 'subkeys', 0, 'disabled');
        self::check_array(false, $ret, 0, 'subkeys', 0, 'expired');
        self::check_array(false, $ret, 0, 'subkeys', 0, 'revoked');
        self::check_array(true, $ret, 0, 'subkeys', 0, 'can_certify');
        self::check_array(false, $ret, 0, 'subkeys', 0, 'can_authenticate');
        self::check_array(false, $ret, 0, 'subkeys', 0, 'is_qualified');
        // TODO: The is_de_vs seems to differ between gpg2 (true) and gpg1 (false) - differenatiate the test
        //self::check_array_from_version('1.9.0', true, $ret, 0, 'subkeys', 0, 'is_de_vs');
        self::check_array(GNUPG_PK_RSA, $ret, 0, 'subkeys', 0, 'pubkey_algo');
        self::check_array('RSA', $ret, 0, 'subkeys', 0, 'pubkey_algo_name');
        self::check_array('rsa2048', $ret, 0, 'subkeys', 0, 'pubkey_algo_string');
        self::check_array(2048, $ret, 0, 'subkeys', 0, 'length');
        self::check_array_from_version('1.7.0', false, $ret, 0, 'subkeys', 0, 'is_cardkey');
        // subkey 2
        self::check_array("9E84AE800874DFF647B6062B46DCA9B3662C7DFC", $ret, 0, 'subkeys', 1, 'fingerprint');
        self::check_array("46DCA9B3662C7DFC", $ret, 0, 'subkeys', 1, 'keyid');
        self::check_array(1567958444, $ret, 0, 'subkeys', 1, 'timestamp');
        self::check_array(0, $ret, 0, 'subkeys', 1, 'expires');
        self::check_array($secret_only, $ret, 0, 'subkeys', 1, 'is_secret');
        self::check_array(true, $ret, 0, 'subkeys', 1, 'can_encrypt');
        self::check_array(false, $ret, 0, 'subkeys', 1, 'can_sign');
        self::check_array(false, $ret, 0, 'subkeys', 1, 'disabled');
        self::check_array(false, $ret, 0, 'subkeys', 1, 'expired');
        self::check_array(false, $ret, 0, 'subkeys', 1, 'revoked');
        self::check_array(false, $ret, 0, 'subkeys', 1, 'can_certify');
        self::check_array(false, $ret, 0, 'subkeys', 1, 'can_authenticate');
        self::check_array(false, $ret, 0, 'subkeys', 1, 'is_qualified');
        // TODO: The is_de_vs seems to differ between gpg2 (true) and gpg1 (false) - differenatiate the test
        // self::check_array_from_version('1.9.0', true, $ret, 0, 'subkeys', 1, 'is_de_vs');
        self::check_array(GNUPG_PK_RSA, $ret, 0, 'subkeys', 1, 'pubkey_algo');
        self::check_array('RSA', $ret, 0, 'subkeys', 1, 'pubkey_algo_name');
        self::check_array('rsa2048', $ret, 0, 'subkeys', 1, 'pubkey_algo_string');
        self::check_array(2048, $ret, 0, 'subkeys', 1, 'length');
        self::check_array_from_version('1.7.0', false, $ret, 0, 'subkeys', 1, 'is_cardkey');
    }
}
