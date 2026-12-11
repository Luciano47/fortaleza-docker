// Fortaleza - criptografia autenticada ponta a ponta (C++ / OpenSSL)
// Mesmo protocolo das 5 linguagens.
// Compilar: g++ -std=c++17 -O2 -o fortaleza fortaleza.cpp -lcrypto
// Uso: ./fortaleza cifrar "senha" "msg" | decifrar "senha" "base64" | --teste
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
using Bytes = std::vector<unsigned char>;
static const int ITER = 200000;
static Bytes hmac256(const Bytes& chave, const Bytes& dados) {
    unsigned int len = 0; Bytes out(EVP_MAX_MD_SIZE);
    HMAC(EVP_sha256(), chave.data(), (int)chave.size(), dados.data(), dados.size(), out.data(), &len);
    out.resize(len); return out;
}
static void chaves(const std::string& senha, const Bytes& nonce, Bytes& enc, Bytes& mac) {
    Bytes dk(64);
    PKCS5_PBKDF2_HMAC(senha.c_str(), (int)senha.size(), nonce.data(), (int)nonce.size(),
                      ITER, EVP_sha256(), 64, dk.data());
    enc.assign(dk.begin(), dk.begin() + 32);
    mac.assign(dk.begin() + 32, dk.end());
}
static Bytes fluxo(const Bytes& chave, const Bytes& nonce, size_t n) {
    Bytes out; unsigned int contador = 0;
    while (out.size() < n) {
        Bytes entrada = nonce;
        entrada.push_back((contador >> 24) & 0xff); entrada.push_back((contador >> 16) & 0xff);
        entrada.push_back((contador >> 8) & 0xff); entrada.push_back(contador & 0xff);
        Bytes bloco = hmac256(chave, entrada);
        out.insert(out.end(), bloco.begin(), bloco.end());
        contador++;
    }
    out.resize(n); return out;
}
static std::string b64(const Bytes& dados) {
    std::string out(((dados.size() + 2) / 3) * 4, '\0');
    int len = EVP_EncodeBlock((unsigned char*)out.data(), dados.data(), (int)dados.size());
    out.resize(len); return out;
}
static Bytes unb64(const std::string& texto) {
    Bytes out((texto.size() / 4) * 3 + 3);
    int len = EVP_DecodeBlock(out.data(), (const unsigned char*)texto.data(), (int)texto.size());
    if (len < 0) throw std::runtime_error("base64 invalido");
    int pad = 0;
    if (!texto.empty() && texto.back() == '=') pad++;
    if (texto.size() > 1 && texto[texto.size() - 2] == '=') pad++;
    out.resize(len - pad); return out;
}
static std::string cifrar(const std::string& senha, const std::string& mensagem) {
    Bytes nonce(16); RAND_bytes(nonce.data(), 16);
    Bytes enc, mac; chaves(senha, nonce, enc, mac);
    Bytes dados(mensagem.begin(), mensagem.end());
    Bytes f = fluxo(enc, nonce, dados.size());
    Bytes cifrado(dados.size());
    for (size_t i = 0; i < dados.size(); i++) cifrado[i] = dados[i] ^ f[i];
    Bytes entrada = nonce;
    entrada.insert(entrada.end(), cifrado.begin(), cifrado.end());
    Bytes tag = hmac256(mac, entrada);
    Bytes pacote = nonce;
    pacote.insert(pacote.end(), tag.begin(), tag.end());
    pacote.insert(pacote.end(), cifrado.begin(), cifrado.end());
    return b64(pacote);
}
static std::string decifrar(const std::string& senha, const std::string& pacoteB64) {
    Bytes bruto = unb64(pacoteB64);
    if (bruto.size() < 48 || b64(bruto) != pacoteB64) throw std::runtime_error("pacote invalido");
    Bytes nonce(bruto.begin(), bruto.begin() + 16);
    Bytes tag(bruto.begin() + 16, bruto.begin() + 48);
    Bytes cifrado(bruto.begin() + 48, bruto.end());
    Bytes enc, mac; chaves(senha, nonce, enc, mac);
    Bytes entrada = nonce;
    entrada.insert(entrada.end(), cifrado.begin(), cifrado.end());
    Bytes esperado = hmac256(mac, entrada);
    if (CRYPTO_memcmp(tag.data(), esperado.data(), 32) != 0)
        throw std::runtime_error("integridade violada ou senha errada");
    Bytes f = fluxo(enc, nonce, cifrado.size());
    std::string out(cifrado.size(), '\0');
    for (size_t i = 0; i < cifrado.size(); i++) out[i] = (char)(cifrado[i] ^ f[i]);
    return out;
}
int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string(argv[1]) == "--teste") {
            std::string pacote = cifrar("senha-forte", "segredo de estado");
            bool ok = decifrar("senha-forte", pacote) == "segredo de estado";
            int falhas = 0;
            try { decifrar("errada", pacote); } catch (...) { falhas++; }
            Bytes bruto = unb64(pacote); bruto.back() ^= 1;
            try { decifrar("senha-forte", b64(bruto)); } catch (...) { falhas++; }
            std::cout << (ok && falhas == 2 ? "OK - todos os testes passaram\n" : "FALHOU\n");
            return ok && falhas == 2 ? 0 : 1;
        }
        if (argc == 4 && std::string(argv[1]) == "cifrar") { std::cout << cifrar(argv[2], argv[3]) << "\n"; return 0; }
        if (argc == 4 && std::string(argv[1]) == "decifrar") { std::cout << decifrar(argv[2], argv[3]) << "\n"; return 0; }
        std::cerr << "Uso: cifrar|decifrar senha valor | --teste\n"; return 2;
    } catch (const std::exception& e) { std::cerr << "Erro: " << e.what() << "\n"; return 1; }
}
