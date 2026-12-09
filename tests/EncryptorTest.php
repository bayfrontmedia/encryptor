<?php

namespace Bayfront\Encryptor\Tests;

use Bayfront\Encryptor\DecryptException;
use Bayfront\Encryptor\EncryptException;
use Bayfront\Encryptor\Encryptor;
use Bayfront\Encryptor\InvalidCipherException;
use PHPUnit\Framework\TestCase;

/*
 * Subclasses which existed before Encryptor::__debugInfo() was added must remain compatible.
 * An incompatible declaration causes a fatal error when this file is loaded.
 */

class EncryptorTestUntypedDebugInfo extends Encryptor
{

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo()
    {
        return ['untyped' => true];
    }

}

class EncryptorTestTypedDebugInfo extends Encryptor
{

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['typed' => true];
    }

}

class EncryptorTest extends TestCase
{

    private const KEY = 'aR9vQ2xL7mN4pT8wZ1yB6cD3fG5hJ0kE';

    private Encryptor $encryptor;

    protected function setUp(): void
    {
        $this->encryptor = new Encryptor(self::KEY);
    }

    /**
     * Encode a payload in the same format as Encryptor::encrypt().
     *
     * @param array<mixed> $payload
     * @return string
     */
    private function encodePayload(array $payload): string
    {
        return base64_encode((string)json_encode($payload));
    }

    /**
     * Decode a payload created by Encryptor::encrypt().
     *
     * @param string $encrypted
     * @return array<string, string>
     */
    private function decodePayload(string $encrypted): array
    {
        /** @var array<string, string> $payload */
        $payload = json_decode(base64_decode($encrypted), true);
        return $payload;
    }

    /*
     * |--------------------------------------------------------------------------
     * | Constructor
     * |--------------------------------------------------------------------------
     */

    public function testDefaultCipher(): void
    {
        $this->assertSame('AES-256-CBC', $this->encryptor->getCipher());
    }

    public function testGetKey(): void
    {
        $this->assertSame(self::KEY, $this->encryptor->getKey());
    }

    public function testCipherIsCaseInsensitive(): void
    {
        $encryptor = new Encryptor(self::KEY, 'aes-128-cbc');
        $this->assertSame('aes-128-cbc', $encryptor->getCipher());
        $this->assertSame('value', $encryptor->decryptString($encryptor->encryptString('value')));
    }

    public function testInvalidCipherThrows(): void
    {
        $this->expectException(InvalidCipherException::class);
        $this->expectExceptionMessage('Invalid cipher method: not-a-cipher');
        new Encryptor(self::KEY, 'not-a-cipher');
    }

    public function testUnsupportedCipherDoesNotThrowOnConstruct(): void
    {
        $encryptor = new Encryptor(self::KEY, 'aes-256-gcm');
        $this->assertSame('aes-256-gcm', $encryptor->getCipher());
    }

    public function testDebugInfoExcludesKey(): void
    {
        $output = print_r($this->encryptor, true);
        $this->assertStringNotContainsString(self::KEY, $output);
        $this->assertStringContainsString('AES-256-CBC', $output);
    }

    public function testSubclassesMayOverrideDebugInfo(): void
    {
        $this->assertSame(['untyped' => true], (new EncryptorTestUntypedDebugInfo(self::KEY))->__debugInfo());
        $this->assertSame(['typed' => true], (new EncryptorTestTypedDebugInfo(self::KEY))->__debugInfo());
    }

    /*
     * |--------------------------------------------------------------------------
     * | Encrypt / decrypt
     * |--------------------------------------------------------------------------
     */

    /**
     * @return array<string, array{mixed}>
     */
    public static function valueProvider(): array
    {
        return [
            'string' => ['A string to encrypt'],
            'empty string' => [''],
            'integer' => [8],
            'float' => [1.5],
            'true' => [true],
            'null' => [null],
            'array' => [['name' => 'John', 'user_id' => 8, 'nested' => ['a' => 1]]],
            'unicode' => ['ñandú / 日本語 / 🙂'],
            'binary' => ["\0\1\2\xff"],
        ];
    }

    /**
     * @dataProvider valueProvider
     */
    public function testRoundTrip(mixed $value): void
    {
        $this->assertSame($value, $this->encryptor->decrypt($this->encryptor->encrypt($value)));
    }

    public function testRoundTripString(): void
    {
        $encrypted = $this->encryptor->encryptString('A string to encrypt');
        $this->assertSame('A string to encrypt', $this->encryptor->decryptString($encrypted));
        $this->assertSame('A string to encrypt', $this->encryptor->decrypt($encrypted, false));
    }

    public function testEncryptWithoutSerializeCoercesScalars(): void
    {
        $this->assertSame('123', $this->encryptor->decryptString($this->encryptor->encrypt(123, false)));
    }

    public function testEncryptProducesUniqueOutput(): void
    {
        $this->assertNotSame($this->encryptor->encrypt('value'), $this->encryptor->encrypt('value'));
    }

    public function testEncryptedPayloadFormat(): void
    {
        $payload = $this->decodePayload($this->encryptor->encrypt('value'));
        $this->assertSame(['iv', 'value', 'hash'], array_keys($payload));
        $this->assertSame(16, strlen(base64_decode($payload['iv'], true) ?: ''));
    }

    public function testDecryptsAcrossInstances(): void
    {
        $encrypted = $this->encryptor->encrypt('value');
        $this->assertSame('value', (new Encryptor(self::KEY))->decrypt($encrypted));
    }

    public function testDecryptsDataWithSurroundingWhitespace(): void
    {
        $encrypted = $this->encryptor->encrypt('value');
        $this->assertSame('value', $this->encryptor->decrypt($encrypted . "\n"));
    }

    /*
     * |--------------------------------------------------------------------------
     * | Unsupported ciphers
     * |--------------------------------------------------------------------------
     */

    /**
     * @return array<string, array{string}>
     */
    public static function unsupportedCipherProvider(): array
    {
        $ciphers = [];

        foreach (['aes-256-ecb', 'aes-256-gcm', 'aes-256-ccm', 'chacha20-poly1305'] as $cipher) {
            if (in_array($cipher, openssl_get_cipher_methods(), true)) {
                $ciphers[$cipher] = [$cipher];
            }
        }

        return $ciphers;
    }

    /**
     * @dataProvider unsupportedCipherProvider
     */
    public function testUnsupportedCipherThrowsEncryptException(string $cipher): void
    {
        $encryptor = new Encryptor(self::KEY, $cipher);
        $this->expectException(EncryptException::class);
        $encryptor->encrypt('value');
    }

    /*
     * |--------------------------------------------------------------------------
     * | Invalid data
     * |--------------------------------------------------------------------------
     */

    public function testDecryptWithWrongKeyThrows(): void
    {
        $encrypted = $this->encryptor->encrypt('value');
        $this->expectException(DecryptException::class);
        $this->expectExceptionMessage('Unable to decrypt data: invalid hash');
        (new Encryptor('a-different-key'))->decrypt($encrypted);
    }

    public function testDecryptWithWrongCipherThrows(): void
    {
        $encrypted = $this->encryptor->encrypt('value');
        $this->expectException(DecryptException::class);
        (new Encryptor(self::KEY, 'AES-128-CBC'))->decrypt($encrypted);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function tamperedFieldProvider(): array
    {
        return [
            'value' => ['value'],
            'hash' => ['hash'],
        ];
    }

    /**
     * @dataProvider tamperedFieldProvider
     */
    public function testDecryptTamperedFieldThrows(string $field): void
    {
        $payload = $this->decodePayload($this->encryptor->encrypt('value'));
        $payload[$field] = strrev($payload[$field]);

        $this->expectException(DecryptException::class);
        $this->expectExceptionMessage('Unable to decrypt data: invalid hash');
        $this->encryptor->decrypt($this->encodePayload($payload));
    }

    public function testDecryptTamperedIvThrows(): void
    {
        $payload = $this->decodePayload($this->encryptor->encrypt('value'));
        $payload['iv'] = base64_encode(random_bytes(16));

        $this->expectException(DecryptException::class);
        $this->expectExceptionMessage('Unable to decrypt data: invalid hash');
        $this->encryptor->decrypt($this->encodePayload($payload));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidDataProvider(): array
    {
        $iv = base64_encode(str_repeat('a', 16));

        $encode = function (mixed $payload): string {
            return base64_encode((string)json_encode($payload));
        };

        return [
            'empty' => [''],
            'not base64' => ['!!!'],
            'not json' => [base64_encode('not json')],
            'json scalar' => [$encode('string')],
            'missing iv' => [$encode(['value' => 'x', 'hash' => 'y'])],
            'missing value' => [$encode(['iv' => $iv, 'hash' => 'y'])],
            'missing hash' => [$encode(['iv' => $iv, 'value' => 'x'])],
            'null field' => [$encode(['iv' => $iv, 'value' => null, 'hash' => 'y'])],
            'short iv' => [$encode(['iv' => base64_encode('short'), 'value' => 'x', 'hash' => 'y'])],
            'iv not base64' => [$encode(['iv' => '!!!', 'value' => 'x', 'hash' => 'y'])],
            'iv integer' => [$encode(['iv' => 123, 'value' => 'x', 'hash' => 'y'])],
            'iv array' => [$encode(['iv' => [1], 'value' => 'x', 'hash' => 'y'])],
            'value array' => [$encode(['iv' => $iv, 'value' => [1], 'hash' => 'y'])],
            'hash array' => [$encode(['iv' => $iv, 'value' => 'x', 'hash' => [1]])],
        ];
    }

    /**
     * @dataProvider invalidDataProvider
     */
    public function testDecryptInvalidDataThrows(string $data): void
    {
        $this->expectException(DecryptException::class);
        $this->encryptor->decrypt($data);
    }

    /**
     * @dataProvider invalidDataProvider
     */
    public function testDecryptStringInvalidDataThrows(string $data): void
    {
        $this->expectException(DecryptException::class);
        $this->encryptor->decryptString($data);
    }

}
