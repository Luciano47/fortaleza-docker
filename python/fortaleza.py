#!/usr/bin/env python3
"""Fortaleza - criptografia autenticada ponta a ponta (Python, so biblioteca padrao).
Protocolo comum as 5 linguagens: PBKDF2-HMAC-SHA256 (200 mil iteracoes) deriva
chave de cifra + chave MAC (256 bits cada); fluxo HMAC-CTR; Encrypt-then-MAC.
Formato: base64(nonce16 | tag32 | texto_cifrado)
Uso: python3 fortaleza.py cifrar "senha" "mensagem" | decifrar "senha" "base64" | --teste
"""
import base64, hashlib, hmac, os, sys
ITER = 200_000
def _chaves(senha: str, nonce: bytes):
    dk = hashlib.pbkdf2_hmac('sha256', senha.encode(), nonce, ITER, dklen=64)
    return dk[:32], dk[32:]
def _fluxo(chave: bytes, nonce: bytes, n: int) -> bytes:
    out, contador = b'', 0
    while len(out) < n:
        out += hmac.new(chave, nonce + contador.to_bytes(4, 'big'), hashlib.sha256).digest()
        contador += 1
    return out[:n]
def cifrar(senha: str, mensagem: str) -> str:
    nonce = os.urandom(16)
    enc, mac = _chaves(senha, nonce)
    dados = mensagem.encode()
    cifrado = bytes(a ^ b for a, b in zip(dados, _fluxo(enc, nonce, len(dados))))
    tag = hmac.new(mac, nonce + cifrado, hashlib.sha256).digest()
    return base64.b64encode(nonce + tag + cifrado).decode()
def decifrar(senha: str, pacote: str) -> str:
    bruto = base64.b64decode(pacote, validate=True)
    if base64.b64encode(bruto).decode() != pacote:
        raise ValueError('pacote nao canonico')
    nonce, tag, cifrado = bruto[:16], bruto[16:48], bruto[48:]
    enc, mac = _chaves(senha, nonce)
    esperado = hmac.new(mac, nonce + cifrado, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, esperado):
        raise ValueError('integridade violada ou senha errada')
    dados = bytes(a ^ b for a, b in zip(cifrado, _fluxo(enc, nonce, len(cifrado))))
    return dados.decode()
if __name__ == '__main__':
    args = sys.argv[1:]
    if args == ['--teste']:
        pacote = cifrar('senha-forte', 'segredo de estado')
        assert decifrar('senha-forte', pacote) == 'segredo de estado'
        for senha, pac in [('errada', pacote)]:
            try: decifrar(senha, pac); raise SystemExit('FALHOU senha errada')
            except ValueError: pass
        adulterado = base64.b64encode(base64.b64decode(pacote)[:-1] + b'X').decode()
        try: decifrar('senha-forte', adulterado); raise SystemExit('FALHOU adulteracao')
        except ValueError: pass
        print('OK - todos os testes passaram')
    elif len(args) == 3 and args[0] == 'cifrar': print(cifrar(args[1], args[2]))
    elif len(args) == 3 and args[0] == 'decifrar': print(decifrar(args[1], args[2]))
    else: print(__doc__); raise SystemExit(2)
