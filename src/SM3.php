<?php

namespace Aiphpsm;

/**
 * SM3 哈希算法实现
 * 国密SM3密码杂凑算法（GB/T 32905-2016）
 */
class SM3
{
    /**
     * SM3初始化向量（IV）
     */
    private static $IV = [
        0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
        0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
    ];

    /**
     * 循环左移 n 位（32位字）
     */
    private static function rotl32($x, $n)
    {
        $n &= 31;
        if ($n === 0) return $x & 0xFFFFFFFF;
        return (($x << $n) | (($x & 0xFFFFFFFF) >> (32 - $n))) & 0xFFFFFFFF;
    }

    /**
     * 布尔函数 FF_j
     */
    private static function FF($x, $y, $z, $j)
    {
        if ($j < 16) {
            return ($x ^ $y ^ $z) & 0xFFFFFFFF;
        }
        return (($x & $y) | ($x & $z) | ($y & $z)) & 0xFFFFFFFF;
    }

    /**
     * 布尔函数 GG_j
     */
    private static function GG($x, $y, $z, $j)
    {
        if ($j < 16) {
            return ($x ^ $y ^ $z) & 0xFFFFFFFF;
        }
        return (($x & $y) | ((~$x) & $z)) & 0xFFFFFFFF;
    }

    /**
     * 置换函数 P0
     */
    private static function P0($x)
    {
        return ($x ^ self::rotl32($x, 9) ^ self::rotl32($x, 17)) & 0xFFFFFFFF;
    }

    /**
     * 置换函数 P1
     */
    private static function P1($x)
    {
        return ($x ^ self::rotl32($x, 15) ^ self::rotl32($x, 23)) & 0xFFFFFFFF;
    }

    /**
     * T_j 常量
     */
    private static function T($j)
    {
        return $j < 16 ? 0x79cc4519 : 0x7a879d8a;
    }

    /**
     * 将4字节大端序转换为32位无符号整数
     */
    private static function bytes4ToUint32($b0, $b1, $b2, $b3)
    {
        return (($b0 & 0xFF) << 24) | (($b1 & 0xFF) << 16) | (($b2 & 0xFF) << 8) | ($b3 & 0xFF);
    }

    /**
     * 将32位整数转换为4字节大端序数组
     */
    private static function uint32ToBytes4($v)
    {
        return [
            ($v >> 24) & 0xFF,
            ($v >> 16) & 0xFF,
            ($v >> 8)  & 0xFF,
            $v         & 0xFF,
        ];
    }

    /**
     * SM3压缩函数：处理一个512位（64字节）分组
     * @param array $V 8个32位字的状态
     * @param array $B 16个32位字的消息分组
     * @return array 新状态
     */
    private static function compress(array $V, array $B)
    {
        // 消息扩展：生成W[0..67] 和 W'[0..63]
        $W = array_fill(0, 68, 0);
        for ($j = 0; $j < 16; $j++) {
            $W[$j] = $B[$j];
        }
        for ($j = 16; $j < 68; $j++) {
            $W[$j] = self::P1($W[$j-16] ^ $W[$j-9] ^ self::rotl32($W[$j-3], 15))
                     ^ self::rotl32($W[$j-13], 7)
                     ^ $W[$j-6];
            $W[$j] &= 0xFFFFFFFF;
        }

        $W1 = array_fill(0, 64, 0);
        for ($j = 0; $j < 64; $j++) {
            $W1[$j] = ($W[$j] ^ $W[$j+4]) & 0xFFFFFFFF;
        }

        // 压缩迭代
        list($A, $B1, $C, $D, $E, $F, $G, $H) = $V;

        for ($j = 0; $j < 64; $j++) {
            $Tj_rot = self::rotl32(self::T($j), $j % 32);
            $SS1 = self::rotl32(
                (self::rotl32($A, 12) + $E + $Tj_rot) & 0xFFFFFFFF,
                7
            );
            $SS2 = ($SS1 ^ self::rotl32($A, 12)) & 0xFFFFFFFF;
            $TT1 = (self::FF($A, $B1, $C, $j) + $D + $SS2 + $W1[$j]) & 0xFFFFFFFF;
            $TT2 = (self::GG($E, $F, $G, $j) + $H + $SS1 + $W[$j]) & 0xFFFFFFFF;

            $D  = $C;
            $C  = self::rotl32($B1, 9);
            $B1 = $A;
            $A  = $TT1;
            $H  = $G;
            $G  = self::rotl32($F, 19);
            $F  = $E;
            $E  = self::P0($TT2);
        }

        return [
            ($V[0] ^ $A)  & 0xFFFFFFFF,
            ($V[1] ^ $B1) & 0xFFFFFFFF,
            ($V[2] ^ $C)  & 0xFFFFFFFF,
            ($V[3] ^ $D)  & 0xFFFFFFFF,
            ($V[4] ^ $E)  & 0xFFFFFFFF,
            ($V[5] ^ $F)  & 0xFFFFFFFF,
            ($V[6] ^ $G)  & 0xFFFFFFFF,
            ($V[7] ^ $H)  & 0xFFFFFFFF,
        ];
    }

    /**
     * 对消息字节数组进行填充，返回填充后的字节数组
     * @param array $bytes 原始字节数组
     * @return array 填充后的字节数组（长度为64的倍数）
     */
    private static function pad(array $bytes)
    {
        $len = count($bytes);
        $bitLen = $len * 8;

        // 追加 0x80
        $bytes[] = 0x80;

        // 填充0x00直到长度 ≡ 56 (mod 64)
        while (count($bytes) % 64 !== 56) {
            $bytes[] = 0x00;
        }

        // 追加64位大端序消息长度（PHP整数最大53位安全，足够）
        // 高32位
        $bytes[] = ($bitLen >> 56) & 0xFF;
        $bytes[] = ($bitLen >> 48) & 0xFF;
        $bytes[] = ($bitLen >> 40) & 0xFF;
        $bytes[] = ($bitLen >> 32) & 0xFF;
        // 低32位
        $bytes[] = ($bitLen >> 24) & 0xFF;
        $bytes[] = ($bitLen >> 16) & 0xFF;
        $bytes[] = ($bitLen >> 8)  & 0xFF;
        $bytes[] = $bitLen         & 0xFF;

        return $bytes;
    }

    /**
     * 将填充后的字节数组按64字节分组，每组转为16个32位字
     * @param array $bytes 填充后的字节数组
     * @return array 分组数组，每组16个32位字
     */
    private static function splitBlocks(array $bytes)
    {
        $blocks = [];
        $total = count($bytes);
        for ($i = 0; $i < $total; $i += 64) {
            $block = [];
            for ($j = 0; $j < 16; $j++) {
                $block[$j] = self::bytes4ToUint32(
                    $bytes[$i + $j*4],
                    $bytes[$i + $j*4 + 1],
                    $bytes[$i + $j*4 + 2],
                    $bytes[$i + $j*4 + 3]
                );
            }
            $blocks[] = $block;
        }
        return $blocks;
    }

    /**
     * SM3哈希计算
     * @param string $data 输入数据（二进制字符串）
     * @return string 哈希结果（64字符十六进制字符串）
     */
    public static function hash($data)
    {
        $V = self::$IV;

        // 转换为字节数组
        if ($data === '') {
            $bytes = [];
        } else {
            $bytes = array_values(unpack('C*', $data));
        }

        // 填充
        $padded = self::pad($bytes);

        // 分块压缩
        $blocks = self::splitBlocks($padded);
        foreach ($blocks as $B) {
            $V = self::compress($V, $B);
        }

        // 输出结果
        $result = '';
        foreach ($V as $word) {
            $result .= sprintf('%08x', $word);
        }
        return $result;
    }

    /**
     * HMAC-SM3计算
     * @param string $data 输入数据
     * @param string $key  密钥
     * @return string HMAC结果（64字符十六进制字符串）
     */
    public static function hmac($data, $key)
    {
        $blockSize = 64; // SM3块大小64字节

        // 密钥长度处理
        if (strlen($key) > $blockSize) {
            $key = hex2bin(self::hash($key));
        }
        $key = str_pad($key, $blockSize, "\x00");

        // ipad / opad
        $ipad = '';
        $opad = '';
        for ($i = 0; $i < $blockSize; $i++) {
            $ipad .= chr(ord($key[$i]) ^ 0x36);
            $opad .= chr(ord($key[$i]) ^ 0x5C);
        }

        $innerHash = self::hash($ipad . $data);
        return self::hash($opad . hex2bin($innerHash));
    }
}
