<?php

namespace Aiphpsm;

/**
 * SM4 对称加密算法实现
 * 国密SM4分组密码算法（原SMS4）
 * 支持ECB和CBC模式
 */
class SM4
{
    /**
     * SM4 S盒
     */
    private static $SBOX = [
        0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
        0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
        0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
        0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
        0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
        0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
        0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
        0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
        0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
        0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
        0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
        0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
        0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
        0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
        0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
        0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
    ];

    /**
     * 系统参数FK
     */
    private static $FK = [0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc];

    /**
     * 常数CK
     */
    private static $CK = [
        0x00070e15, 0x1c232a31, 0x383f464d, 0x545b6269,
        0x70777e85, 0x8c939aa1, 0xa8afb6bd, 0xc4cbd2d9,
        0xe0e7eef5, 0xfc030a11, 0x181f262d, 0x343b4249,
        0x50575e65, 0x6c737a81, 0x888f969d, 0xa4abb2b9,
        0xc0c7ced5, 0xdce3eaf1, 0xf8ff060d, 0x141b2229,
        0x30373e45, 0x4c535a61, 0x686f767d, 0x848b9299,
        0xa0a7aeb5, 0xbcc3cad1, 0xd8dfe6ed, 0xf4fb0209,
        0x10171e25, 0x2c333a41, 0x484f565d, 0x646b7279,
    ];

    /**
     * 循环左移
     */
    private static function rotl($x, $n)
    {
        $n &= 31;
        return (($x << $n) | ($x >> (32 - $n))) & 0xFFFFFFFF;
    }

    /**
     * 非线性变换 τ
     */
    private static function tau($A)
    {
        $b0 = self::$SBOX[($A >> 24) & 0xFF];
        $b1 = self::$SBOX[($A >> 16) & 0xFF];
        $b2 = self::$SBOX[($A >> 8) & 0xFF];
        $b3 = self::$SBOX[$A & 0xFF];
        return ($b0 << 24) | ($b1 << 16) | ($b2 << 8) | $b3;
    }

    /**
     * 线性变换 L
     */
    private static function L($B)
    {
        return $B ^ self::rotl($B, 2) ^ self::rotl($B, 10) ^ self::rotl($B, 18) ^ self::rotl($B, 24);
    }

    /**
     * 线性变换 L'（密钥扩展用）
     */
    private static function L_prime($B)
    {
        return $B ^ self::rotl($B, 13) ^ self::rotl($B, 23);
    }

    /**
     * 合成置换 T
     */
    private static function T($A)
    {
        return self::L(self::tau($A));
    }

    /**
     * 合成置换 T'（密钥扩展用）
     */
    private static function T_prime($A)
    {
        return self::L_prime(self::tau($A));
    }

    /**
     * 密钥扩展，生成轮密钥
     * @param string $key 128位密钥（hex字符串或16字节二进制）
     * @return array 32个轮密钥
     */
    private static function keyExpansion($key)
    {
        // 将密钥转换为字节数组
        if (strlen($key) === 32) {
            // hex字符串
            $keyBytes = array_values(unpack('C*', hex2bin($key)));
        } elseif (strlen($key) === 16) {
            // 二进制字符串
            $keyBytes = array_values(unpack('C*', $key));
        } else {
            throw new \Exception('SM4密钥必须是16字节（128位）');
        }

        // 将密钥字节转换为4个32位字
        $MK = [];
        for ($i = 0; $i < 4; $i++) {
            $MK[$i] = ($keyBytes[$i * 4] << 24) | ($keyBytes[$i * 4 + 1] << 16) | ($keyBytes[$i * 4 + 2] << 8) | $keyBytes[$i * 4 + 3];
        }

        // 初始化K
        $K = [];
        for ($i = 0; $i < 4; $i++) {
            $K[$i] = $MK[$i] ^ self::$FK[$i];
        }

        // 生成轮密钥
        $rk = [];
        for ($i = 0; $i < 32; $i++) {
            $rk[$i] = $K[$i] ^ self::T_prime($K[$i + 1] ^ $K[$i + 2] ^ $K[$i + 3] ^ self::$CK[$i]);
            $K[$i + 4] = $rk[$i];
        }

        return $rk;
    }

    /**
     * 加密单个128位分组
     * @param array $block 16字节数组
     * @param array $rk 轮密钥
     * @return array 加密后的16字节数组
     */
    private static function encryptBlock($block, $rk)
    {
        // 将字节转换为4个32位字
        $X = [];
        for ($i = 0; $i < 4; $i++) {
            $X[$i] = ($block[$i * 4] << 24) | ($block[$i * 4 + 1] << 16) | ($block[$i * 4 + 2] << 8) | $block[$i * 4 + 3];
        }

        // 32轮迭代
        for ($i = 0; $i < 32; $i++) {
            $tmp = $X[$i + 1] ^ $X[$i + 2] ^ $X[$i + 3] ^ $rk[$i];
            $X[$i + 4] = $X[$i] ^ self::T($tmp);
        }

        // 反序输出
        $result = [];
        for ($i = 0; $i < 4; $i++) {
            $word = $X[35 - $i];
            $result[] = ($word >> 24) & 0xFF;
            $result[] = ($word >> 16) & 0xFF;
            $result[] = ($word >> 8) & 0xFF;
            $result[] = $word & 0xFF;
        }

        return $result;
    }

    /**
     * 解密单个128位分组
     * @param array $block 16字节数组
     * @param array $rk 轮密钥
     * @return array 解密后的16字节数组
     */
    private static function decryptBlock($block, $rk)
    {
        // 解密时轮密钥逆序使用
        $rkReverse = array_reverse($rk);
        return self::encryptBlock($block, $rkReverse);
    }

    /**
     * PKCS7填充
     * @param string $data 原始数据
     * @param int $blockSize 块大小（字节）
     * @return string 填充后的数据
     */
    private static function pkcs7Pad($data, $blockSize = 16)
    {
        $padLen = $blockSize - (strlen($data) % $blockSize);
        return $data . str_repeat(chr($padLen), $padLen);
    }

    /**
     * 移除PKCS7填充
     * @param string $data 填充后的数据
     * @return string 原始数据
     */
    private static function pkcs7Unpad($data)
    {
        $padLen = ord($data[strlen($data) - 1]);
        if ($padLen < 1 || $padLen > 16) {
            throw new \Exception('无效的PKCS7填充');
        }
        // 验证填充
        for ($i = strlen($data) - $padLen; $i < strlen($data); $i++) {
            if (ord($data[$i]) !== $padLen) {
                throw new \Exception('无效的PKCS7填充');
            }
        }
        return substr($data, 0, strlen($data) - $padLen);
    }

    /**
     * ECB模式加密
     * @param string $plaintext 明文（二进制字符串）
     * @param string $key 密钥（16字节二进制或32字节hex）
     * @return string 密文（hex字符串）
     */
    public static function encryptECB($plaintext, $key)
    {
        $rk = self::keyExpansion($key);
        $padded = self::pkcs7Pad($plaintext);
        $bytes = array_values(unpack('C*', $padded));
        $result = [];

        for ($i = 0; $i < count($bytes); $i += 16) {
            $block = array_slice($bytes, $i, 16);
            $encrypted = self::encryptBlock($block, $rk);
            $result = array_merge($result, $encrypted);
        }

        return bin2hex(pack('C*', ...$result));
    }

    /**
     * ECB模式解密
     * @param string $ciphertext 密文（hex字符串）
     * @param string $key 密钥（16字节二进制或32字节hex）
     * @return string 明文（二进制字符串）
     */
    public static function decryptECB($ciphertext, $key)
    {
        $rk = self::keyExpansion($key);
        $bytes = array_values(unpack('C*', hex2bin($ciphertext)));
        $result = [];

        for ($i = 0; $i < count($bytes); $i += 16) {
            $block = array_slice($bytes, $i, 16);
            $decrypted = self::decryptBlock($block, $rk);
            $result = array_merge($result, $decrypted);
        }

        $plaintext = pack('C*', ...$result);
        return self::pkcs7Unpad($plaintext);
    }

    /**
     * CBC模式加密
     * @param string $plaintext 明文（二进制字符串）
     * @param string $key 密钥（16字节二进制或32字节hex）
     * @param string $iv 初始向量（16字节二进制或32字节hex，默认全零）
     * @return string 密文（hex字符串）
     */
    public static function encryptCBC($plaintext, $key, $iv = null)
    {
        $rk = self::keyExpansion($key);

        // 处理IV
        if ($iv === null) {
            $ivBytes = array_fill(0, 16, 0);
        } elseif (strlen($iv) === 32) {
            $ivBytes = array_values(unpack('C*', hex2bin($iv)));
        } elseif (strlen($iv) === 16) {
            $ivBytes = array_values(unpack('C*', $iv));
        } else {
            throw new \Exception('IV必须是16字节（128位）');
        }

        $padded = self::pkcs7Pad($plaintext);
        $bytes = array_values(unpack('C*', $padded));
        $result = [];
        $prevBlock = $ivBytes;

        for ($i = 0; $i < count($bytes); $i += 16) {
            $block = array_slice($bytes, $i, 16);

            // CBC: 与前一个密文块（或IV）异或
            for ($j = 0; $j < 16; $j++) {
                $block[$j] ^= $prevBlock[$j];
            }

            $encrypted = self::encryptBlock($block, $rk);
            $result = array_merge($result, $encrypted);
            $prevBlock = $encrypted;
        }

        return bin2hex(pack('C*', ...$result));
    }

    /**
     * CBC模式解密
     * @param string $ciphertext 密文（hex字符串）
     * @param string $key 密钥（16字节二进制或32字节hex）
     * @param string $iv 初始向量（16字节二进制或32字节hex，默认全零）
     * @return string 明文（二进制字符串）
     */
    public static function decryptCBC($ciphertext, $key, $iv = null)
    {
        $rk = self::keyExpansion($key);

        // 处理IV
        if ($iv === null) {
            $ivBytes = array_fill(0, 16, 0);
        } elseif (strlen($iv) === 32) {
            $ivBytes = array_values(unpack('C*', hex2bin($iv)));
        } elseif (strlen($iv) === 16) {
            $ivBytes = array_values(unpack('C*', $iv));
        } else {
            throw new \Exception('IV必须是16字节（128位）');
        }

        $bytes = array_values(unpack('C*', hex2bin($ciphertext)));
        $result = [];
        $prevBlock = $ivBytes;

        for ($i = 0; $i < count($bytes); $i += 16) {
            $block = array_slice($bytes, $i, 16);
            $decrypted = self::decryptBlock($block, $rk);

            // CBC: 与前一个密文块（或IV）异或
            for ($j = 0; $j < 16; $j++) {
                $decrypted[$j] ^= $prevBlock[$j];
            }

            $result = array_merge($result, $decrypted);
            $prevBlock = $block;
        }

        $plaintext = pack('C*', ...$result);
        return self::pkcs7Unpad($plaintext);
    }

    /**
     * 生成随机SM4密钥
     * @return string 16字节随机密钥（hex字符串）
     */
    public static function generateKey()
    {
        return bin2hex(random_bytes(16));
    }

    /**
     * 生成随机IV
     * @return string 16字节随机IV（hex字符串）
     */
    public static function generateIV()
    {
        return bin2hex(random_bytes(16));
    }
}
