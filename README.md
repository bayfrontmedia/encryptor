## Encryptor

A fast, simple two-way encryption library utilizing OpenSSL.

- [License](#license)
- [Author](#author)
- [Requirements](#requirements)
- [Installation](#installation)
- [Tests](#tests)
- [Usage](#usage)

## License

This project is open source and available under the [MIT License](LICENSE).

## Author

<img src="https://cdn1.onbayfront.com/bfm/brand/bfm-logo.svg" alt="Bayfront Media" width="250" />

- [Bayfront Media homepage](https://www.bayfrontmedia.com?utm_source=github&amp;utm_medium=direct)
- [Bayfront Media GitHub](https://github.com/bayfrontmedia)

## Requirements

- PHP `^8.0` (Tested up to `8.5`)
- OpenSSL PHP extension
- JSON PHP extension

## Installation

```shell
composer require bayfrontmedia/encryptor
```

## Tests

```shell
composer install
composer test
composer analyse
```

## Usage

### Start using Encryptor

A private, reproducible key must be passed to the constructor. 
The same key must be used when encrypting and decrypting.
If the key used to encrypt a value is lost, it will not be able to be decrypted.

An optional second constructor parameter allows you to specify which [cipher method](https://www.php.net/manual/en/function.openssl-get-cipher-methods.php) to use.
By default, Encryptor uses `AES-256-CBC`.

If an invalid cipher method is used, a `Bayfront\Encryptor\InvalidCipherException` exception will be thrown.

Cipher methods which do not use an Initialization Vector (such as ECB modes) and authenticated (AEAD) cipher methods
(such as GCM, CCM and ChaCha20-Poly1305) are not supported, and a `Bayfront\Encryptor\EncryptException` exception
will be thrown when attempting to encrypt with them.

OpenSSL pads a key shorter than the cipher's key length with null bytes, and ignores any characters beyond it.
For the best security, use a random key of exactly the cipher's key length (32 bytes for `AES-256-CBC`),
for example one generated with `random_bytes(32)` and stored securely.

```php
use Bayfront\Encryptor\Encryptor;

$encryptor = new Encryptor('private_key');
```

### Public methods

- [getKey](#getkey)
- [getCipher](#getcipher)
- [encrypt](#encrypt)
- [encryptString](#encryptstring)
- [decrypt](#decrypt)
- [decryptString](#decryptstring)

<hr />

### getKey

**Description:**

Returns the encryption key.

**Parameters:**

- None

**Returns:**

- (string)

<hr />

### getCipher

**Description:**

Returns the cipher method used for encryption.

**Parameters:**

- None

**Returns:**

- (string)

<hr />

### encrypt

**Description:**

Encrypts a given value. 

**Parameters:**

- `$value` (mixed)
- `$serialize = true` (bool)

**Returns:**

- (string)

**Throws:**

- `Bayfront\Encryptor\EncryptException`

**Example:**

```php
try {

    $encrypted = $encryptor->encrypt([
        'name' => 'John',
        'user_id' => 8
    ]);

} catch (EncryptException $e) {
    die($e->getMessage());
}
```

<hr />

### encryptString

**Description:**

Encrypts a string without serialization. 

**Parameters:**

- `$value` (string)

**Returns:**

- (string)

**Throws:**

- `Bayfront\Encryptor\EncryptException`

**Example:**

```php
try {

    $encrypted_string = $encryptor->encryptString('A string to encrypt');

} catch (EncryptException $e) {
    die($e->getMessage());
}
```

<hr />

### decrypt

**Description:**

Decrypts a given value. 

**Parameters:**

- `$data` (string)
- `$unserialize = true` (bool)

**Returns:**

- (mixed)

**Throws:**

- `Bayfront\Encryptor\DecryptException`

**Example:**

```php
try {

    $decrypted = $encryptor->decrypt($encrypted);

} catch (DecryptException $e) {
    die($e->getMessage());
}
```

<hr />

### decryptString

**Description:**

Decrypts a string without unserialization. 

**Parameters:**

- `$data` (string)

**Returns:**

- (string)

**Throws:**

- `Bayfront\Encryptor\DecryptException`

**Example:**

```php
try {

    $decrypted_string = $encryptor->decryptString($encrypted_string);

} catch (DecryptException $e) {
    die($e->getMessage());
}
```