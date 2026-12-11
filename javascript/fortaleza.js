// Fortaleza - criptografia autenticada ponta a ponta (JavaScript/Node, modulo crypto)
// Mesmo protocolo das 5 linguagens. Uso: node fortaleza.js cifrar "senha" "msg"
// node fortaleza.js decifrar "senha" "base64" | node fortaleza.js --teste
const crypto = require('crypto');
const ITER = 200000;
function chaves(senha, nonce) {
  const dk = crypto.pbkdf2Sync(senha, nonce, ITER, 64, 'sha256');
  return [dk.subarray(0, 32), dk.subarray(32)];
}
function fluxo(chave, nonce, n) {
  const partes = []; let total = 0, contador = 0;
  while (total < n) {
    const c = Buffer.alloc(4); c.writeUInt32BE(contador++);
    const bloco = crypto.createHmac('sha256', chave).update(Buffer.concat([nonce, c])).digest();
    partes.push(bloco); total += bloco.length;
  }
  return Buffer.concat(partes).subarray(0, n);
}
function cifrar(senha, mensagem) {
  const nonce = crypto.randomBytes(16);
  const [enc, mac] = chaves(senha, nonce);
  const dados = Buffer.from(mensagem, 'utf8');
  const f = fluxo(enc, nonce, dados.length);
  const cifrado = Buffer.from(dados.map((b, i) => b ^ f[i]));
  const tag = crypto.createHmac('sha256', mac).update(Buffer.concat([nonce, cifrado])).digest();
  return Buffer.concat([nonce, tag, cifrado]).toString('base64');
}
function decifrar(senha, pacote) {
  const bruto = Buffer.from(pacote, 'base64');
  if (bruto.length < 48 || bruto.toString('base64') !== pacote) throw new Error('pacote invalido');
  const nonce = bruto.subarray(0, 16), tag = bruto.subarray(16, 48), cifrado = bruto.subarray(48);
  const [enc, mac] = chaves(senha, nonce);
  const esperado = crypto.createHmac('sha256', mac).update(Buffer.concat([nonce, cifrado])).digest();
  if (!crypto.timingSafeEqual(tag, esperado)) throw new Error('integridade violada ou senha errada');
  const f = fluxo(enc, nonce, cifrado.length);
  return Buffer.from(cifrado.map((b, i) => b ^ f[i])).toString('utf8');
}
const args = process.argv.slice(2);
if (args[0] === '--teste') {
  const pacote = cifrar('senha-forte', 'segredo de estado');
  console.assert(decifrar('senha-forte', pacote) === 'segredo de estado');
  let falhou = 0;
  try { decifrar('errada', pacote); } catch { falhou++; }
  const adulterado = Buffer.from(pacote, 'base64'); adulterado[adulterado.length - 1] ^= 1;
  try { decifrar('senha-forte', adulterado.toString('base64')); } catch { falhou++; }
  if (falhou !== 2) { console.log('FALHOU'); process.exit(1); }
  console.log('OK - todos os testes passaram');
} else if (args.length === 3 && args[0] === 'cifrar') console.log(cifrar(args[1], args[2]));
else if (args.length === 3 && args[0] === 'decifrar') console.log(decifrar(args[1], args[2]));
else { console.log('Uso: cifrar|decifrar senha valor | --teste'); process.exit(2); }
