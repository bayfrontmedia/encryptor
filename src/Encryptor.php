<?php

namespace Bayfront\Encryptor;

use Exception;
use SensitiveParameter;

class Encryptor
{

    protected string $key;
    protected string $cipher;

    /**
     * Uppercase cipher methods supported by OpenSSL, cached across instances.
     *
     * @var array<string, true>|null
     */
    private static ?array $cipherMethods = null;

    /**
     * Encrypt constructor.
     *
     * @param string $key (Encryption key)
     * @param string $cipher (Encryption algorithm)
     * @throws InvalidCipherException
     */
    public function __construct(#[SensitiveParameter] string $key, string $cipher = 'AES-256-CBC')
    {

        /*
         * Ensure openssl_get_cipher_methods() returns uppercase values
         * (OpenSSL 1.1.1 does not)
         */

        if (self::$cipherMethods === null) {
            self::$cipherMethods = array_fill_keys(array_map('strtoupper', openssl_get_cipher_methods()), true);
        }

        if (!isset(self::$cipherMethods[strtoupper($cipher)])) {
            throw new InvalidCipherException('Invalid cipher method: ' . $cipher);
        }

        $this->key = $key;
        $this->cipher = $cipher;
    }

    /**
     * Excludes the encryption key from var_dump() and print_r() output.
     *
     * No native return type is declared, so existing subclasses which define
     * __debugInfo() without one remain compatible.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo()
    {
        $vars = get_object_vars($this);
        unset($vars['key']);
        return $vars;
    }

    /**
     * Create a single-use random Initialization Vector.
     *
     * @return string
     * @throws EncryptException
     */
    protected function _createIv(): string
    {

        /*
         * Authenticated (AEAD) ciphers require a tag which is not supported,
         * and ciphers without an IV (such as ECB) are not supported.
         */

        if (preg_match('/(-(gcm|ccm|ocb|siv)|poly1305)$/i', $this->cipher)) {
            throw new EncryptException('Unable to create Initialization Vector: unsupported cipher method');
        }

        $length = openssl_cipher_iv_length($this->cipher);

        if (!is_int($length) || $length < 1) {
            throw new EncryptException('Unable to create Initialization Vector: unsupported cipher method');
        }

        try {
            return random_bytes($length);
        } catch (Exception) {
            throw new EncryptException('Unable to create Initialization Vector');
        }

    }

    /**
     * Returns the encryption key.
     *
     * @return string
     */
    public function getKey(): string
    {
        return $this->key;
    }

    /**
     * Returns the cipher method used for encryption.
     *
     * @return string
     */
    public function getCipher(): string
    {
        return $this->cipher;
    }

    /**
     * Create a MAC for a given value.
     *
     * @param string $iv
     * @param mixed $value
     * @return string
     */
    protected function _createHash(string $iv, mixed $value): string
    {
        /** @phpstan-ignore binaryOp.invalid (Kept as mixed for backwards compatibility) */
        return hash_hmac('sha256', $iv . $value, $this->key);
    }

    /**
     * Encrypts a given value.
     *
     * @param mixed $value
     * @param bool $serialize
     * @return string
     * @throws EncryptException
     */
    public function encrypt(mixed $value, bool $serialize = true): string
    {

        if (true === $serialize) {
            $value = serialize($value);
        }

        // Single-use random Initialization Vector

        $iv = $this->_createIv();

        /*
         * Encrypted value.
         * Non-string values are passed as-is to retain PHP's type coercion.
         */

        /** @phpstan-ignore argument.type */
        $value = openssl_encrypt($value, $this->cipher, $this->key, 0, $iv);

        if (false === $value) {
            throw new EncryptException('Unable to encrypt value');
        }

        // With value encrypted, create a hash used to verify its authenticity when decrypting

        $iv = base64_encode($iv);

        $json = json_encode([
            'iv' => $iv,
            'value' => $value,
            'hash' => $this->_createHash($iv, $value)
        ], JSON_UNESCAPED_SLASHES);

        if (false === $json) {
            throw new EncryptException('Unable to encrypt value');
        }

        return base64_encode($json);

    }

    /**
     * Encrypts a string without serialization.
     *
     * @param string $value
     * @return string
     * @throws EncryptException
     */
    public function encryptString(string $value): string
    {
        return $this->encrypt($value, false);
    }

    /**
     * Decrypts a given value.
     *
     * @param string $data
     * @param bool $unserialize
     * @return mixed
     * @throws DecryptException
     */
    public function decrypt(string $data, bool $unserialize = true): mixed
    {

        $decrypted = $this->decryptRaw($data);

        if (true === $unserialize) {
            return unserialize($decrypted);
        }

        return $decrypted;

    }

    /**
     * Decrypts a string without unserialization.
     *
     * @param string $data
     * @return string
     * @throws DecryptException
     */
    public function decryptString(string $data): string
    {
        /** @noinspection PhpUnnecessaryLocalVariableInspection */
        $decrypted = $this->decrypt($data, false);
        /** @var string $decrypted (decrypt() without unserialization always returns a string) */
        return $decrypted;
    }

    /**
     * Validates, authenticates and decrypts data without unserialization.
     *
     * @param string $data
     * @return string
     * @throws DecryptException
     */
    private function decryptRaw(string $data): string
    {

        $data = json_decode(base64_decode($data), true);

        // Check the validity of the data

        if (!is_array($data)
            || !isset($data['iv'], $data['value'], $data['hash'])
            || !is_string($data['iv'])
            || !is_string($data['value'])
            || !is_string($data['hash'])) {
            throw new DecryptException('Unable to decrypt data: invalid data');
        }

        $iv = base64_decode($data['iv'], true);

        if (!is_string($iv) || strlen($iv) !== openssl_cipher_iv_length($this->cipher)) {
            throw new DecryptException('Unable to decrypt data: invalid data');
        }

        // Check the validity of the hash

        if (!hash_equals($this->_createHash($data['iv'], $data['value']), $data['hash'])) {
            throw new DecryptException('Unable to decrypt data: invalid hash');
        }

        // Attempt to decrypt

        $decrypted = openssl_decrypt($data['value'], $this->cipher, $this->key, 0, $iv);

        if (false === $decrypted) {
            throw new DecryptException('Unable to decrypt data');
        }

        return $decrypted;

    }

}
