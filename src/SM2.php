<?php

namespace Aiphpsm;

/**
 * SM2 椭圆曲线公钥密码算法实现
 * 国密SM2算法，支持：
 * - 密钥对生成
 * - 数字签名与验证
 * - 非对称加密与解密
 *
 * 依赖：PHP GMP扩展（用于大数运算）
 * 公私钥均以明文hex字符串存取
 */
class SM2
{
    /**
     * 生成SM2密钥对
     * @return array ['privateKey' => hex, 'publicKey' => hex(04||x||y)]
     */
    public static function generateKeyPair()
    {
        SM2Curve::initParams();
        $n = SM2Curve::$gmpN;
        $G = [SM2Curve::$gmpGx, SM2Curve::$gmpGy];

        // 生成随机私钥 d ∈ [1, n-2]
        do {
            $dBytes = random_bytes(32);
            $d = gmp_init(bin2hex($dBytes), 16);
        } while (gmp_cmp($d, 1) < 0 || gmp_cmp($d, gmp_sub($n, 1)) >= 0);

        // 计算公钥 Q = d*G
        $Q = SM2Curve::pointMul($d, $G);

        $privateKeyHex = SM2Utils::gmpToHex($d);
        $publicKeyHex  = '04' . SM2Utils::gmpToHex($Q[0]) . SM2Utils::gmpToHex($Q[1]);

        return [
            'privateKey' => strtolower($privateKeyHex),
            'publicKey'  => strtolower($publicKeyHex),
        ];
    }

    /**
     * SM2数字签名
     * @param string $message 待签名消息（原始字符串）
     * @param string $privateKeyHex 私钥（64字符hex）
     * @param string $pubKeyHex 公钥（130字符hex，04||x||y）
     * @param string|null $idHex 用户标识（hex，默认"1234567812345678"）
     * @return string 签名（hex字符串，r||s，128字符）
     */
    public static function sign($message, $privateKeyHex, $pubKeyHex, $idHex = '')
    {
        SM2Curve::initParams();
        $n = SM2Curve::$gmpN;
        $G = [SM2Curve::$gmpGx, SM2Curve::$gmpGy];

        $d = gmp_init($privateKeyHex, 16);

        // 计算ZA
        $ZA = SM2Utils::computeZA($pubKeyHex, $idHex);

        // 计算消息摘要 e = H(ZA || M)
        $eHex = SM3::hash(hex2bin($ZA . bin2hex($message)));
        $e = gmp_init($eHex, 16);

        do {
            // 生成随机数 k ∈ [1, n-1]
            do {
                $kBytes = random_bytes(32);
                $k = gmp_init(bin2hex($kBytes), 16);
            } while (gmp_cmp($k, 1) < 0 || gmp_cmp($k, gmp_sub($n, 1)) >= 0);

            // 计算点 (x1, y1) = k*G
            $P1 = SM2Curve::pointMul($k, $G);
            $x1 = $P1[0];

            // r = (e + x1) mod n
            $r = gmp_mod(gmp_add($e, $x1), $n);

            // 若 r=0 或 r+k=n，重新生成
            if (gmp_cmp($r, 0) === 0 || gmp_cmp(gmp_add($r, $k), $n) === 0) {
                continue;
            }

            // s = ((1+d)^(-1) * (k - r*d)) mod n
            $d1Inv = gmp_invert(gmp_mod(gmp_add($d, 1), $n), $n);
            $rd    = gmp_mod(gmp_mul($r, $d), $n);
            $krd   = gmp_mod(gmp_sub($k, $rd), $n);
            if (gmp_cmp($krd, 0) < 0) {
                $krd = gmp_add($krd, $n);
            }
            $s = gmp_mod(gmp_mul($d1Inv, $krd), $n);

        } while (gmp_cmp($s, 0) === 0);

        $rHex = SM2Utils::gmpToHex($r);
        $sHex = SM2Utils::gmpToHex($s);

        return strtolower($rHex . $sHex);
    }

    /**
     * SM2签名验证
     * @param string $message 原始消息
     * @param string $signatureHex 签名（hex，r||s，128字符）
     * @param string $pubKeyHex 公钥（130字符hex，04||x||y）
     * @param string|null $idHex 用户标识（hex）
     * @return bool 验证结果
     */
    public static function verify($message, $signatureHex, $pubKeyHex, $idHex = '')
    {
        SM2Curve::initParams();
        $n = SM2Curve::$gmpN;
        $G = [SM2Curve::$gmpGx, SM2Curve::$gmpGy];

        if (strlen($signatureHex) !== 128) {
            return false;
        }

        $rHex = substr($signatureHex, 0, 64);
        $sHex = substr($signatureHex, 64, 64);
        $r = gmp_init($rHex, 16);
        $s = gmp_init($sHex, 16);

        // 检查 r, s ∈ [1, n-1]
        if (gmp_cmp($r, 1) < 0 || gmp_cmp($r, gmp_sub($n, 1)) > 0) return false;
        if (gmp_cmp($s, 1) < 0 || gmp_cmp($s, gmp_sub($n, 1)) > 0) return false;

        // 解析公钥
        $pubHex = strlen($pubKeyHex) === 130 ? substr($pubKeyHex, 2) : $pubKeyHex;
        $Qx = gmp_init(substr($pubHex, 0, 64), 16);
        $Qy = gmp_init(substr($pubHex, 64, 64), 16);
        $Q  = [$Qx, $Qy];

        // 计算ZA
        $ZA = SM2Utils::computeZA($pubKeyHex, $idHex);

        // 计算消息摘要 e
        $eHex = SM3::hash(hex2bin($ZA . bin2hex($message)));
        $e = gmp_init($eHex, 16);

        // t = (r + s) mod n
        $t = gmp_mod(gmp_add($r, $s), $n);
        if (gmp_cmp($t, 0) === 0) return false;

        // 计算点 P = s*G + t*Q
        $sG = SM2Curve::pointMul($s, $G);
        $tQ = SM2Curve::pointMul($t, $Q);
        $P  = SM2Curve::pointAdd($sG, $tQ);

        if ($P === null) return false;

        // R = (e + x1) mod n
        $R = gmp_mod(gmp_add($e, $P[0]), $n);

        return gmp_cmp($R, $r) === 0;
    }

    /**
     * SM2加密（C1||C3||C2格式，符合GM/T 0009-2012）
     * @param string $plaintext 明文（原始字符串）
     * @param string $pubKeyHex 公钥（130字符hex，04||x||y）
     * @return string 密文（hex字符串，C1||C3||C2）
     */
    public static function encrypt($plaintext, $pubKeyHex)
    {
        SM2Curve::initParams();
        $n = SM2Curve::$gmpN;
        $G = [SM2Curve::$gmpGx, SM2Curve::$gmpGy];

        // 解析公钥
        $pubHex = strlen($pubKeyHex) === 130 ? substr($pubKeyHex, 2) : $pubKeyHex;
        $Qx = gmp_init(substr($pubHex, 0, 64), 16);
        $Qy = gmp_init(substr($pubHex, 64, 64), 16);
        $Q  = [$Qx, $Qy];

        $mLen  = strlen($plaintext);
        $mBytes = array_values(unpack('C*', $plaintext));

        do {
            // 生成随机数 k ∈ [1, n-1]
            do {
                $kBytes = random_bytes(32);
                $k = gmp_init(bin2hex($kBytes), 16);
            } while (gmp_cmp($k, 1) < 0 || gmp_cmp($k, gmp_sub($n, 1)) >= 0);

            // C1 = k*G
            $C1Point = SM2Curve::pointMul($k, $G);
            $C1 = '04' . SM2Utils::gmpToHex($C1Point[0]) . SM2Utils::gmpToHex($C1Point[1]);

            // kQ = k*Q
            $kQ    = SM2Curve::pointMul($k, $Q);
            $x2Hex = SM2Utils::gmpToHex($kQ[0]);
            $y2Hex = SM2Utils::gmpToHex($kQ[1]);

            // t = KDF(x2||y2, mLen)
            $t = SM2Utils::kdf($x2Hex . $y2Hex, $mLen);

            // 检查t是否全零
            $tBytes  = SM2Utils::hexToBytes($t);
            $allZero = true;
            foreach ($tBytes as $b) {
                if ($b !== 0) { $allZero = false; break; }
            }
        } while ($allZero);

        // C2 = M XOR t
        $C2Bytes = [];
        for ($i = 0; $i < $mLen; $i++) {
            $C2Bytes[] = $mBytes[$i] ^ $tBytes[$i];
        }
        $C2 = SM2Utils::bytesToHex($C2Bytes);

        // C3 = SM3(x2||M||y2)
        $C3 = SM3::hash(hex2bin($x2Hex . bin2hex($plaintext) . $y2Hex));

        // 输出 C1||C3||C2
        return strtolower($C1 . $C3 . $C2);
    }

    /**
     * SM2解密（C1||C3||C2格式）
     * @param string $ciphertextHex 密文（hex字符串，C1||C3||C2）
     * @param string $privateKeyHex 私钥（64字符hex）
     * @return string 明文（原始字符串）
     * @throws \Exception 解密失败时抛出异常
     */
    public static function decrypt($ciphertextHex, $privateKeyHex)
    {
        SM2Curve::initParams();

        $d = gmp_init($privateKeyHex, 16);

        // 解析C1（65字节 = 130字符，04||x||y）
        if (strlen($ciphertextHex) < 130 + 64) {
            throw new \Exception('密文格式错误：长度不足');
        }

        $C1Hex = substr($ciphertextHex, 0, 130);
        if (substr($C1Hex, 0, 2) !== '04') {
            throw new \Exception('密文格式错误：C1不是非压缩点格式');
        }

        $C1x = gmp_init(substr($C1Hex, 2, 64), 16);
        $C1y = gmp_init(substr($C1Hex, 66, 64), 16);
        $C1  = [$C1x, $C1y];

        // C3（32字节 = 64字符）
        $C3Hex = substr($ciphertextHex, 130, 64);

        // C2（剩余部分）
        $C2Hex = substr($ciphertextHex, 194);
        $mLen  = strlen($C2Hex) / 2;

        // 计算 dC1 = d*C1
        $dC1   = SM2Curve::pointMul($d, $C1);
        $x2Hex = SM2Utils::gmpToHex($dC1[0]);
        $y2Hex = SM2Utils::gmpToHex($dC1[1]);

        // t = KDF(x2||y2, mLen)
        $t       = SM2Utils::kdf($x2Hex . $y2Hex, $mLen);
        $tBytes  = SM2Utils::hexToBytes($t);
        $C2Bytes = SM2Utils::hexToBytes($C2Hex);

        // M = C2 XOR t
        $mBytes = [];
        for ($i = 0; $i < $mLen; $i++) {
            $mBytes[] = $C2Bytes[$i] ^ $tBytes[$i];
        }
        $plaintext = pack('C*', ...$mBytes);

        // 验证 C3 = SM3(x2||M||y2)
        $C3Check = SM3::hash(hex2bin($x2Hex . bin2hex($plaintext) . $y2Hex));
        if (strtolower($C3Check) !== strtolower($C3Hex)) {
            throw new \Exception('SM2解密失败：C3校验不通过，密文可能已被篡改');
        }

        return $plaintext;
    }

    /**
     * 从私钥推导公钥
     * @param string $privateKeyHex 私钥（64字符hex）
     * @return string 公钥（130字符hex，04||x||y）
     */
    public static function getPublicKeyFromPrivate($privateKeyHex)
    {
        SM2Curve::initParams();
        $d = gmp_init($privateKeyHex, 16);
        $G = [SM2Curve::$gmpGx, SM2Curve::$gmpGy];
        $Q = SM2Curve::pointMul($d, $G);
        return strtolower('04' . SM2Utils::gmpToHex($Q[0]) . SM2Utils::gmpToHex($Q[1]));
    }

    /**
     * SM2数字签名（ASN.1 DER编码格式）
     * @param string $message 待签名消息（原始字符串）
     * @param string $privateKeyHex 私钥（64字符hex）
     * @param string $pubKeyHex 公钥（130字符hex，04||x||y）
     * @param string|null $idHex 用户标识（hex，默认""）
     * @return string 签名（ASN.1 DER编码的hex字符串，SEQUENCE{INTEGER r, INTEGER s}）
     */
    public static function signAsn1($message, $privateKeyHex, $pubKeyHex, $idHex = '')
    {
        $rawHex = self::sign($message, $privateKeyHex, $pubKeyHex, $idHex);
        return self::rawSignatureToAsn1($rawHex);
    }

    /**
     * SM2签名验证（ASN.1 DER编码格式）
     * @param string $message 原始消息
     * @param string $asn1SignatureHex 签名（ASN.1 DER编码的hex字符串）
     * @param string $pubKeyHex 公钥（130字符hex，04||x||y）
     * @param string|null $idHex 用户标识（hex）
     * @return bool 验证结果
     */
    public static function verifyAsn1($message, $asn1SignatureHex, $pubKeyHex, $idHex = '')
    {
        $rawHex = self::asn1SignatureToRaw($asn1SignatureHex);
        if ($rawHex === false) {
            return false;
        }
        return self::verify($message, $rawHex, $pubKeyHex, $idHex);
    }

    /**
     * 将原始签名（r||s hex，128字符）编码为ASN.1 DER格式
     * @param string $rawHex 原始签名hex（r||s，128字符）
     * @return string ASN.1 DER编码的hex字符串
     */
    public static function rawSignatureToAsn1($rawHex)
    {
        $rHex = substr($rawHex, 0, 64);
        $sHex = substr($rawHex, 64, 64);

        $rDer = self::encodeAsn1Integer($rHex);
        $sDer = self::encodeAsn1Integer($sHex);

        $seqContent = $rDer . $sDer;
        $seqLen     = strlen($seqContent) / 2;
        $seqLenHex  = self::encodeAsn1Length($seqLen);

        return strtolower('30' . $seqLenHex . $seqContent);
    }

    /**
     * 将ASN.1 DER格式签名解码为原始签名（r||s hex，128字符）
     * @param string $asn1Hex ASN.1 DER编码的hex字符串
     * @return string|false 原始签名hex（r||s，128字符），解析失败返回false
     */
    public static function asn1SignatureToRaw($asn1Hex)
    {
        $asn1Hex = strtolower($asn1Hex);
        $pos = 0;

        // 解析 SEQUENCE tag
        if (substr($asn1Hex, $pos, 2) !== '30') {
            return false;
        }
        $pos += 2;

        // 解析 SEQUENCE 长度
        $seqLen = self::decodeAsn1Length($asn1Hex, $pos);
        if ($seqLen === false) {
            return false;
        }

        // 解析 r INTEGER
        $rResult = self::decodeAsn1Integer($asn1Hex, $pos);
        if ($rResult === false) {
            return false;
        }
        [$rHex, $pos] = $rResult;

        // 解析 s INTEGER
        $sResult = self::decodeAsn1Integer($asn1Hex, $pos);
        if ($sResult === false) {
            return false;
        }
        [$sHex, $pos] = $sResult;

        // 补齐到32字节（64字符）
        $rHex = str_pad($rHex, 64, '0', STR_PAD_LEFT);
        $sHex = str_pad($sHex, 64, '0', STR_PAD_LEFT);

        return strtolower($rHex . $sHex);
    }

    /**
     * 将整数hex编码为ASN.1 DER INTEGER格式
     * @param string $hexVal 整数hex字符串
     * @return string DER编码的hex字符串
     */
    private static function encodeAsn1Integer($hexVal)
    {
        // 去除前导零（但保留至少一个字节）
        $hexVal = ltrim($hexVal, '0');
        if ($hexVal === '') {
            $hexVal = '00';
        }
        // 若长度为奇数，补前导0
        if (strlen($hexVal) % 2 !== 0) {
            $hexVal = '0' . $hexVal;
        }
        // 若最高位为1（>= 0x80），需在前面补 0x00 防止被解释为负数
        if (hexdec(substr($hexVal, 0, 2)) >= 0x80) {
            $hexVal = '00' . $hexVal;
        }
        $len    = strlen($hexVal) / 2;
        $lenHex = self::encodeAsn1Length($len);
        return '02' . $lenHex . $hexVal;
    }

    /**
     * 编码ASN.1 DER长度字段
     * @param int $len 长度值
     * @return string 长度字段hex字符串
     */
    private static function encodeAsn1Length($len)
    {
        if ($len < 0x80) {
            return sprintf('%02x', $len);
        } elseif ($len <= 0xFF) {
            return '81' . sprintf('%02x', $len);
        } else {
            return '82' . sprintf('%04x', $len);
        }
    }

    /**
     * 从ASN.1 DER数据中解码长度字段（仅读取，不移动pos）
     * @param string $hex hex字符串
     * @param int &$pos 当前位置（字符偏移），读取后会更新
     * @return int|false 长度值
     */
    private static function decodeAsn1Length($hex, &$pos)
    {
        $firstByte = hexdec(substr($hex, $pos, 2));
        $pos += 2;
        if ($firstByte < 0x80) {
            return $firstByte;
        }
        $numBytes = $firstByte & 0x7F;
        $lenHex   = substr($hex, $pos, $numBytes * 2);
        $pos     += $numBytes * 2;
        return hexdec($lenHex);
    }

    /**
     * 从ASN.1 DER数据中解码一个INTEGER
     * @param string $hex hex字符串
     * @param int &$pos 当前位置（字符偏移），读取后会更新
     * @return array|false [integerHex, newPos]，失败返回false
     */
    private static function decodeAsn1Integer($hex, &$pos)
    {
        // 检查 INTEGER tag
        if (substr($hex, $pos, 2) !== '02') {
            return false;
        }
        $pos += 2;

        // 读取长度
        $len = self::decodeAsn1Length($hex, $pos);
        if ($len === false) {
            return false;
        }

        // 读取整数值
        $intHex = substr($hex, $pos, $len * 2);
        $pos   += $len * 2;

        // 去除ASN.1补的前导 00（用于表示正数）
        while (strlen($intHex) > 2 && substr($intHex, 0, 2) === '00') {
            $intHex = substr($intHex, 2);
        }

        return [$intHex, $pos];
    }

    /**
     * 验证公钥是否在曲线上
     * @param string $pubKeyHex 公钥（130字符hex，04||x||y）
     * @return bool
     */
    public static function isValidPublicKey($pubKeyHex)
    {
        SM2Curve::initParams();
        $p = SM2Curve::$gmpP;
        $a = SM2Curve::$gmpA;
        $b = SM2Curve::$gmpB;

        $hex = strlen($pubKeyHex) === 130 ? substr($pubKeyHex, 2) : $pubKeyHex;
        if (strlen($hex) !== 128) return false;

        $x = gmp_init(substr($hex, 0, 64), 16);
        $y = gmp_init(substr($hex, 64, 64), 16);

        // 验证点在曲线上：y² ≡ x³ + ax + b (mod p)
        $lhs = gmp_mod(gmp_mul($y, $y), $p);
        $rhs = gmp_mod(
            gmp_add(
                gmp_add(
                    gmp_powm($x, gmp_init(3), $p),
                    gmp_mod(gmp_mul($a, $x), $p)
                ),
                $b
            ),
            $p
        );

        return gmp_cmp($lhs, $rhs) === 0;
    }
}
