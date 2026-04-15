<?php

namespace Aiphpsm;

/**
 * SM2 辅助工具函数
 * 包含：数据格式转换、KDF密钥派生、ZA用户标识计算
 */
class SM2Utils
{
    /**
     * 将GMP整数转换为固定长度的hex字符串（大端序，补零）
     */
    public static function gmpToHex($n, $len = 64)
    {
        $hex = gmp_strval($n, 16);
        return str_pad($hex, $len, '0', STR_PAD_LEFT);
    }

    /**
     * 将hex字符串转换为字节数组
     */
    public static function hexToBytes($hex)
    {
        return array_values(unpack('C*', hex2bin($hex)));
    }

    /**
     * 将字节数组转换为hex字符串
     */
    public static function bytesToHex($bytes)
    {
        return bin2hex(pack('C*', ...$bytes));
    }

    /**
     * 密钥派生函数 KDF（基于SM3）
     * @param string $Z 输入（hex字符串）
     * @param int $klen 输出密钥长度（字节）
     * @return string 派生密钥（hex字符串）
     */
    public static function kdf($Z, $klen)
    {
        $ct = 1;
        $k = '';

        while (strlen($k) / 2 < $klen) {
            $ctHex = sprintf('%08x', $ct);
            $k .= SM3::hash(hex2bin($Z . $ctHex));
            $ct++;
        }

        return substr($k, 0, $klen * 2);
    }

    /**
     * 计算用户标识ZA（SM2签名预处理）
     * @param string $pubKeyHex 公钥hex（04||x||y，128字符）
     * @param string|null $idHex 用户标识hex（默认为"31323334353637383132333435363738"即"1234567812345678"）
     * @return string ZA（hex字符串）
     */
    public static function computeZA($pubKeyHex, $idHex = '')
    {
        SM2Curve::initParams();

        if ($idHex === '' || $idHex === null) {
            // 默认用户标识 "1234567812345678"
            $idHex = bin2hex('1234567812345678');
        }

        $idLen = strlen($idHex) / 2; // 字节长度
        $entla = sprintf('%04x', $idLen * 8); // 比特长度，2字节

        $aHex  = self::gmpToHex(SM2Curve::$gmpA);
        $bHex  = self::gmpToHex(SM2Curve::$gmpB);
        $GxHex = self::gmpToHex(SM2Curve::$gmpGx);
        $GyHex = self::gmpToHex(SM2Curve::$gmpGy);

        // 公钥去掉04前缀
        if (strlen($pubKeyHex) === 130) {
            $pubKeyHex = substr($pubKeyHex, 2);
        }
        $xAHex = substr($pubKeyHex, 0, 64);
        $yAHex = substr($pubKeyHex, 64, 64);

        $data = $entla . $idHex . $aHex . $bHex . $GxHex . $GyHex . $xAHex . $yAHex;
        return SM3::hash(hex2bin($data));
    }
}
