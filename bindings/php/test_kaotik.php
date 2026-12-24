<?php
// Ortak değerler (bindings/vectors/interop.txt) ve gidiş-dönüş. Çalıştırma: php bindings/php/test_kaotik.php
declare(strict_types=1);
require __DIR__ . "/Kaotik.php";

function check(bool $ok, string $what): void { if (!$ok) { throw new Exception("FAILED: $what"); } }
function refused(callable $f, string $what): void
{
    try { $f(); } catch (KaotikException) { return; }
    throw new Exception("accepted: $what");
}

$v = [];
foreach (file(__DIR__ . "/../vectors/interop.txt", FILE_IGNORE_NEW_LINES) as $l) {
    if ($l !== "" && $l[0] !== "#") { [$n, $h] = explode(" ", $l); $v[$n] = hex2bin($h); }
}
[$msg, $aad, $pw, $hash] = [$v["message"], $v["aad"], $v["password"], $v["password_hash"]];

check(Kaotik::open($v["key"], $v["sealed"], $aad) === $msg, "open");
check(Kaotik::openFrom($v["kem_secret"], $v["sealed_to"], $aad) === $msg, "openFrom");
check(Kaotik::verify($v["sign_public"], $msg, $v["signature"], $aad), "verify");
check(!Kaotik::verify($v["sign_public"], $msg . "\0", $v["signature"], $aad), "verify refuses a changed message");
check(Kaotik::slhVerify($v["slh_public"], $msg, $v["slh_signature"], $aad), "slhVerify");
check(Kaotik::verifyPassword($pw, $hash) && !Kaotik::verifyPassword($pw . "x", $hash), "verifyPassword");
check(Kaotik::decryptWithPassword($v["password_file"], $pw) === $msg, "decryptWithPassword");
refused(fn() => Kaotik::open($v["key"], $v["sealed"]), "open without the aad");
check(Kaotik::batchVerify($v["batch_public"], $v["batch_message"], $v["batch_header"], $v["batch_proof"], $aad), "batchVerify");
check(!Kaotik::batchVerify($v["batch_public"], $msg, $v["batch_header"], $v["batch_proof"], $aad), "batchVerify refuses");

$key = Kaotik::generateKey();
check(strlen($key) === 32 && $key !== Kaotik::generateKey(), "generateKey");
check(Kaotik::open($key, Kaotik::seal($key, $msg)) === $msg, "seal");
check(Kaotik::open($key, Kaotik::seal($key, "")) === "", "seal empty");
check(Kaotik::open($key, Kaotik::seal($key, "a\0b")) === "a\0b", "embedded NUL");
refused(fn() => Kaotik::seal("short", $msg), "short key");
[$ks, $kp] = Kaotik::kemKeypair();
check(Kaotik::openFrom($ks, Kaotik::sealTo($kp, $msg, $aad), $aad) === $msg, "sealTo");
[$ss, $sp] = Kaotik::signKeypair();
check(Kaotik::verify($sp, $msg, Kaotik::sign($ss, $msg, $aad), $aad), "sign");
$batch = [$msg, "", "a\0b", $aad];
[$bh, $bp] = Kaotik::batchSign($ss, $batch, $aad);
check(strlen($bh) === 4792 && count($bp) === 4, "batchSign sizes");
foreach ($batch as $i => $m) { check(Kaotik::batchVerify($sp, $m, $bh, $bp[$i], $aad), "batch $i"); }
check(!Kaotik::batchVerify($sp, $batch[0], $bh, $bp[1], $aad), "batch proof of another message");
refused(fn() => Kaotik::batchSign($ss, [], $aad), "empty batch");
$h = Kaotik::hashPassword("çok gizli");
check(Kaotik::verifyPassword("çok gizli", $h) && !Kaotik::verifyPassword("cok gizli", $h), "hashPassword");
check(Kaotik::decryptWithPassword(Kaotik::encryptWithPassword($msg, $pw), $pw) === $msg, "encryptWithPassword");
echo "php binding OK\n";
