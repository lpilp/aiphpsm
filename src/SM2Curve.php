<?php

namespace Aiphpsm;

/**
 * SM2 椭圆曲线参数与基础运算
 * 包含：曲线参数、GMP资源缓存、模运算、点运算
 */
class SM2Curve
{
    // SM2推荐曲线参数 (256位素数域)
    private static $p  = 'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF';
    private static $a  = 'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC';
    private static $b  = '28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93';
    private static $n  = 'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123';
    private static $Gx = '32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7';
    private static $Gy = 'BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0';

    // GMP资源缓存
    public static $gmpP  = null;
    public static $gmpA  = null;
    public static $gmpB  = null;
    public static $gmpN  = null;
    public static $gmpGx = null;
    public static $gmpGy = null;

    /**
     * 初始化GMP曲线参数
     */
    public static function initParams()
    {
        if (self::$gmpP !== null) return;
        self::$gmpP  = gmp_init(self::$p,  16);
        self::$gmpA  = gmp_init(self::$a,  16);
        self::$gmpB  = gmp_init(self::$b,  16);
        self::$gmpN  = gmp_init(self::$n,  16);
        self::$gmpGx = gmp_init(self::$Gx, 16);
        self::$gmpGy = gmp_init(self::$Gy, 16);
    }

    // =========================================================
    // 模运算
    // =========================================================

    /**
     * 模加
     */
    public static function modAdd($a, $b, $m)
    {
        return gmp_mod(gmp_add($a, $b), $m);
    }

    /**
     * 模减
     */
    public static function modSub($a, $b, $m)
    {
        $r = gmp_mod(gmp_sub($a, $b), $m);
        if (gmp_cmp($r, 0) < 0) {
            $r = gmp_add($r, $m);
        }
        return $r;
    }

    /**
     * 模乘
     */
    public static function modMul($a, $b, $m)
    {
        return gmp_mod(gmp_mul($a, $b), $m);
    }

    /**
     * 模逆（扩展欧几里得算法）
     */
    public static function modInv($a, $m)
    {
        return gmp_invert($a, $m);
    }

    // =========================================================
    // 椭圆曲线点运算
    // =========================================================

    /**
     * 椭圆曲线点加法（仿射坐标）
     * @param array|null $P 点P [x, y] 或 null（无穷远点）
     * @param array|null $Q 点Q [x, y] 或 null（无穷远点）
     * @return array|null 结果点
     */
    public static function pointAdd($P, $Q)
    {
        self::initParams();
        $p = self::$gmpP;

        if ($P === null) return $Q;
        if ($Q === null) return $P;

        list($x1, $y1) = $P;
        list($x2, $y2) = $Q;

        // 检查是否为同一点
        if (gmp_cmp($x1, $x2) === 0) {
            if (gmp_cmp($y1, $y2) !== 0) {
                return null; // P + (-P) = 无穷远点
            }
            return self::pointDouble($P);
        }

        // λ = (y2 - y1) / (x2 - x1) mod p
        $dy = self::modSub($y2, $y1, $p);
        $dx = self::modSub($x2, $x1, $p);
        $lambda = self::modMul($dy, self::modInv($dx, $p), $p);

        // x3 = λ² - x1 - x2 mod p
        $x3 = self::modSub(self::modSub(self::modMul($lambda, $lambda, $p), $x1, $p), $x2, $p);
        // y3 = λ(x1 - x3) - y1 mod p
        $y3 = self::modSub(self::modMul($lambda, self::modSub($x1, $x3, $p), $p), $y1, $p);

        return [$x3, $y3];
    }

    /**
     * 椭圆曲线点倍乘（点加自身）
     * @param array $P 点P [x, y]
     * @return array|null 结果点
     */
    public static function pointDouble($P)
    {
        self::initParams();
        $p = self::$gmpP;
        $a = self::$gmpA;

        if ($P === null) return null;
        list($x1, $y1) = $P;

        // 检查y1是否为0
        if (gmp_cmp($y1, 0) === 0) return null;

        // λ = (3x1² + a) / (2y1) mod p
        $num = self::modAdd(self::modMul(gmp_init(3), self::modMul($x1, $x1, $p), $p), $a, $p);
        $den = self::modMul(gmp_init(2), $y1, $p);
        $lambda = self::modMul($num, self::modInv($den, $p), $p);

        // x3 = λ² - 2x1 mod p
        $x3 = self::modSub(self::modMul($lambda, $lambda, $p), self::modMul(gmp_init(2), $x1, $p), $p);
        // y3 = λ(x1 - x3) - y1 mod p
        $y3 = self::modSub(self::modMul($lambda, self::modSub($x1, $x3, $p), $p), $y1, $p);

        return [$x3, $y3];
    }

    /**
     * 椭圆曲线标量乘法（二进制展开法）
     * @param \GMP $k 标量
     * @param array $P 基点 [x, y]
     * @return array|null 结果点 k*P
     */
    public static function pointMul($k, $P)
    {
        $result = null;
        $addend = $P;

        $kBin = gmp_strval($k, 2);
        for ($i = strlen($kBin) - 1; $i >= 0; $i--) {
            if ($kBin[$i] === '1') {
                $result = self::pointAdd($result, $addend);
            }
            $addend = self::pointDouble($addend);
        }

        return $result;
    }
}
