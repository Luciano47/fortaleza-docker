<?php
declare(strict_types=1);
// Fortaleza - criptografia autenticada ponta a ponta (PHP)
// Mesmo protocolo das 5 linguagens.
// Uso: php fortaleza.php cifrar "senha" "msg" | decifrar "senha" "base64" | --teste
const ITER = 200000;
function chaves(string $senha, string $nonce): array {
    $dk = hash_pbkdf2('sha256', $senha, $nonce, ITER, 64, true);
    return [substr($dk, 0, 32), substr($dk, 32)];
}
function fluxo(string $chave, string $nonce, int $n): string {
    $out = ''; $contador = 0;
    while (strlen($out) < $n) {
        $out .= hash_hmac('sha256', $nonce . pack('N', $contador), $chave, true);
        $contador++;
    }
    return substr($out, 0, $n);
}
function cifrar(string $senha, string $mensagem): string {
    $nonce = random_bytes(16);
    [$enc, $mac] = chaves($senha, $nonce);
    $cifrado = $mensagem ^ fluxo($enc, $nonce, strlen($mensagem));
    $tag = hash_hmac('sha256', $nonce . $cifrado, $mac, true);
    return base64_encode($nonce . $tag . $cifrado);
}
function decifrar(string $senha, string $pacote): string {
    $bruto = base64_decode($pacote, true);
    if ($bruto === false || strlen($bruto) < 48 || base64_encode($bruto) !== $pacote) throw new RuntimeException('pacote invalido');
    $nonce = substr($bruto, 0, 16); $tag = substr($bruto, 16, 32); $cifrado = substr($bruto, 48);
    [$enc, $mac] = chaves($senha, $nonce);
    $esperado = hash_hmac('sha256', $nonce . $cifrado, $mac, true);
    if (!hash_equals($tag, $esperado)) throw new RuntimeException('integridade violada ou senha errada');
    return $cifrado ^ fluxo($enc, $nonce, strlen($cifrado));
}
$args = array_slice($argv, 1);
if ($args === ['--teste']) {
    $pacote = cifrar('senha-forte', 'segredo de estado');
    $ok = decifrar('senha-forte', $pacote) === 'segredo de estado';
    $falhas = 0;
    try { decifrar('errada', $pacote); } catch (RuntimeException) { $falhas++; }
    $bruto = base64_decode($pacote); $bruto[strlen($bruto) - 1] = chr(ord($bruto[strlen($bruto) - 1]) ^ 1);
    try { decifrar('senha-forte', base64_encode($bruto)); } catch (RuntimeException) { $falhas++; }
    echo ($ok && $falhas === 2) ? "OK - todos os testes passaram\n" : "FALHOU\n";
    exit($ok && $falhas === 2 ? 0 : 1);
} elseif (count($args) === 3 && $args[0] === 'cifrar') echo cifrar($args[1], $args[2]), PHP_EOL;
elseif (count($args) === 3 && $args[0] === 'decifrar') echo decifrar($args[1], $args[2]), PHP_EOL;
else { fwrite(STDERR, "Uso: cifrar|decifrar senha valor | --teste\n"); exit(2); }
