<?php
/**
 * 国密算法测试文件
 * 测试 SM2、SM3、SM4 三大类的所有功能
 */

require_once __DIR__ . '/../vendor/autoload.php';

use Aiphpsm\SM2;
use Aiphpsm\SM3;
use Aiphpsm\SM4;

// 检查GMP扩展
if (!extension_loaded('gmp')) {
    die("错误：需要PHP GMP扩展支持SM2运算，请安装并启用gmp扩展\n");
}

echo "========================================\n";
echo "       国密算法 PHP 实现测试\n";
echo "========================================\n\n";

$allPassed = true;

function testCase($name, $result, $expected = null)
{
    global $allPassed;
    if ($expected !== null) {
        $pass = (strtolower($result) === strtolower($expected));
    } else {
        $pass = ($result !== false && $result !== null && $result !== '');
    }
    $status = $pass ? '✓ PASS' : '✗ FAIL';
    if (!$pass) $allPassed = false;
    echo "  [{$status}] {$name}\n";
    if (!$pass && $expected !== null) {
        echo "         期望: {$expected}\n";
        echo "         实际: {$result}\n";
    }
}

// ========================================
// SM3 测试
// ========================================
echo "【SM3 哈希算法测试】\n";

// 标准测试向量
testCase(
    'SM3 空字符串',
    SM3::hash(''),
    '1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b'
);

testCase(
    'SM3 "abc"',
    SM3::hash('abc'),
    '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0'
);

$msg64 = str_repeat('a', 64);
testCase('SM3 64字节消息', SM3::hash($msg64));

// HMAC-SM3
testCase('HMAC-SM3', SM3::hmac('hello', 'key'));

echo "\n";

// ========================================
// SM4 测试
// ========================================
echo "【SM4 对称加密测试】\n";

$key = '0123456789abcdeffedcba9876543210';
$plaintext = 'Hello, SM4 World!';

// ECB模式
$encrypted = SM4::encryptECB($plaintext, $key);
$decrypted = SM4::decryptECB($encrypted, $key);
testCase('SM4 ECB 加解密', $decrypted, $plaintext);

// CBC模式
$iv = '00000000000000000000000000000000';
$encryptedCBC = SM4::encryptCBC($plaintext, $key, $iv);
$decryptedCBC = SM4::decryptCBC($encryptedCBC, $key, $iv);
testCase('SM4 CBC 加解密', $decryptedCBC, $plaintext);

// 随机密钥
$randomKey = SM4::generateKey();
$randomIV  = SM4::generateIV();
testCase('SM4 生成随机密钥', $randomKey);
testCase('SM4 生成随机IV', $randomIV);

$enc2 = SM4::encryptCBC($plaintext, $randomKey, $randomIV);
$dec2 = SM4::decryptCBC($enc2, $randomKey, $randomIV);
testCase('SM4 随机密钥CBC加解密', $dec2, $plaintext);

echo "\n";

// ========================================
// SM2 测试
// ========================================
echo "【SM2 椭圆曲线算法测试】\n";

// 密钥对生成
$kp = SM2::generateKeyPair();
testCase('SM2 生成密钥对（私钥）', $kp['privateKey']);
testCase('SM2 生成密钥对（公钥）', $kp['publicKey']);

// 公钥验证
testCase('SM2 公钥有效性验证', SM2::isValidPublicKey($kp['publicKey']) ? 'valid' : 'invalid', 'valid');

// 从私钥推导公钥
$derivedPub = SM2::getPublicKeyFromPrivate($kp['privateKey']);
testCase('SM2 从私钥推导公钥', $derivedPub, $kp['publicKey']);

// 签名与验证
$message = 'Hello, SM2!';
$sig = SM2::sign($message, $kp['privateKey'], $kp['publicKey']);
testCase('SM2 签名', $sig);
testCase('SM2 验签（正确）', SM2::verify($message, $sig, $kp['publicKey']) ? 'true' : 'false', 'true');
testCase('SM2 验签（篡改）', SM2::verify('tampered', $sig, $kp['publicKey']) ? 'true' : 'false', 'false');

// ASN.1签名
$asn1Sig = SM2::signAsn1($message, $kp['privateKey'], $kp['publicKey']);
testCase('SM2 ASN.1签名', $asn1Sig);
testCase('SM2 ASN.1验签（正确）', SM2::verifyAsn1($message, $asn1Sig, $kp['publicKey']) ? 'true' : 'false', 'true');
testCase('SM2 ASN.1验签（篡改）', SM2::verifyAsn1('tampered', $asn1Sig, $kp['publicKey']) ? 'true' : 'false', 'false');

// 加密与解密
$ciphertext = SM2::encrypt($message, $kp['publicKey']);
testCase('SM2 加密', $ciphertext);
$decryptedMsg = SM2::decrypt($ciphertext, $kp['privateKey']);
testCase('SM2 解密', $decryptedMsg, $message);

echo "\n========================================\n";
echo $allPassed ? "  全部测试通过！\n" : "  存在失败的测试，请检查！\n";
echo "========================================\n";
